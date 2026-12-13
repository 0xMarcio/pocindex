#!/usr/bin/env python3
"""Discover immutable source files for published PoC links."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import time
from http.client import HTTPException
from pathlib import Path
from urllib import error, parse, request

import archive_pocs as archive
import releases
import source_artifacts
from update_cves import README_PATHS

MANIFEST = archive.DIRECTORY / 'sources.json'
SCAN_VERSION = 7
MIN_SCAN_VERSION = 4
MAX_SOURCE_BYTES = 2_000_000
README_NAMES = {path.lower() for path in README_PATHS.values()}
IGNORE = {'.git', '.github', 'node_modules', 'vendor', 'third_party', '__pycache__', 'venv', '.venv'}
INTEGRITY_ERRORS = {'readme-hash-mismatch', 'source-hash-mismatch',
                    'source-review-hash-mismatch', 'source-review-identity-mismatch'}


def repository_source(url: str) -> bool:
    parts = parse.urlsplit(url).path.strip('/').split('/')
    return bool(archive.link_health.repository(url) and
                (len(parts) == 2 or len(parts) >= 4 and parts[2] in {'blob', 'tree', 'raw'}))


class Deferred(Exception):
    pass


class GitHubRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        origin, destination = parse.urlsplit(req.full_url), parse.urlsplit(newurl)
        if (destination.scheme != 'https' or destination.netloc != origin.netloc
                or destination.netloc not in {'api.github.com', 'raw.githubusercontent.com'}):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class GitHub:
    def __init__(self, token: str, requests: int, seconds: int):
        self.token, self.remaining = token, requests
        self.deadline = time.monotonic() + seconds
        self.last_request = 0.0
        self.successful_responses = 0
        self.transport_failures = 0
        self.invalid_responses = 0

    def read(self, url: str, *, limit=MAX_SOURCE_BYTES) -> bytes:
        if self.remaining <= 0 or time.monotonic() >= self.deadline:
            raise Deferred('run-budget')
        time.sleep(max(0, .25 - (time.monotonic() - self.last_request)))
        self.remaining -= 1
        self.last_request = time.monotonic()
        headers = {'User-Agent': archive.AGENT, 'Accept': 'application/vnd.github+json'}
        if parse.urlsplit(url).netloc == 'api.github.com' and self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        try:
            with request.build_opener(GitHubRedirect).open(request.Request(url, headers=headers), timeout=20) as response:
                remaining = response.headers.get('X-RateLimit-Remaining')
                if remaining is not None and int(remaining) < 300:
                    raise Deferred('github-quota-reserve')
                body = archive.response_bytes(response, limit)
                self.successful_responses += 1
                return body
        except error.HTTPError as exc:
            code = exc.code
            limited = bool(exc.headers.get('Retry-After')) or exc.headers.get('X-RateLimit-Remaining') == '0'
            exc.close()
            if ((code == 401 and parse.urlsplit(url).netloc == 'api.github.com')
                    or code == 429 or code >= 500 or (code == 403 and limited)):
                raise Deferred(f'github-http-{code}') from None
            raise
        except (OSError, HTTPException, EOFError, archive.ArchiveError):
            self.transport_failures += 1
            raise

    def json(self, url: str):
        try:
            return json.loads(self.read(url, limit=8_000_000))
        except ValueError:
            self.invalid_responses += 1
            raise

    def invalid(self, reason: str):
        self.invalid_responses += 1
        raise ValueError(reason)


def reproduction_path(path: str) -> bool:
    parts = path.replace('_', ' ').split('/')
    return any(releases.POC_RE.search(part) or
               re.search(r'(?:^|[. -])exp(?:$|[. -])', part, re.I)
               for part in (re.sub(r'\bpayload\b', '', p, flags=re.I) for p in parts))


def source_rank(path: str, cves) -> tuple:
    named = bool(source_artifacts.identity_cves(path) & set(cves))
    reproduction = reproduction_path(path)
    code = bool(source_artifacts.SOURCE_RE.search(path)) or path.lower().endswith('.html')
    return (not named, not reproduction, not code, path)


def candidate_paths(tree: list[dict], target: dict, readme: str = '',
                    reviewed_blobs: dict[str, dict] | None = None) -> list[dict]:
    parsed = parse.urlsplit(target['original'])
    parts = parse.unquote(parsed.path).strip('/').split('/')
    scope = '/'.join(parts[4:]) if len(parts) > 4 and parts[2] in {'blob', 'tree', 'raw'} else ''
    exact = len(parts) > 4 and parts[2] in {'blob', 'raw'}
    result = []
    reviewed_blobs = reviewed_blobs or {}
    for entry in tree:
        path = entry.get('path', '')
        reviewed = reviewed_blobs.get(path)
        size = entry.get('size')
        bounded = isinstance(size, int) and size > 0 and (size <= MAX_SOURCE_BYTES or reviewed)
        if (entry.get('type') != 'blob' or entry.get('mode') not in {'100644', '100755'}
                or not source_artifacts.valid_path(path)
                or not bounded
                or any(part.lower() in IGNORE for part in path.split('/'))):
            continue
        if scope and (path != scope if exact else not path.startswith(scope.rstrip('/') + '/')):
            continue
        named = source_artifacts.identity_cves(path)
        if named and not named.intersection(target['cves']):
            continue
        name = Path(path).name.lower()
        if not (exact or releases.CODE_FILE_RE.search(path) or name.endswith(('.md', '.rst', '.markdown', '.html', '.asm', '.lua'))
                or name in README_NAMES):
            continue
        result.append(entry)
    if len(result) > 100 and not exact:
        readme = parse.unquote(readme).lower()
        evidence = [entry for entry in result if source_artifacts.identity_cves(entry['path'])
                    or reproduction_path(entry['path']) or entry['path'].lower() in readme]
        folders = {str(Path(entry['path']).parent) for entry in evidence}
        readmes = {scope.lower() + '/' + name if scope else name for name in README_NAMES}
        result = [entry for entry in result if str(Path(entry['path']).parent) in folders or entry['path'].lower() in readmes]
    return sorted(result, key=lambda e: source_rank(e['path'], target['cves']))


def reviewed_companions(target: dict, repository: str, revision: str,
                        parts: list[str], reviews: list[dict]) -> tuple[dict, dict]:
    if (len(parts) < 5 or parts[2] not in {'blob', 'raw'} or parts[3] != revision):
        return {}, {}
    anchor = '/'.join(parts[4:])
    matching = [review for review in reviews if review['repository'].lower() == repository.lower()
                and review['revision'] == revision and review['cve'] in target['cves']]
    anchors = {review['cve']: review['sha256'] for review in matching if review['path'] == anchor}
    companions = {}
    for review in matching:
        if review['cve'] in anchors and review['path'] != anchor:
            companions.setdefault(review['path'], {})[review['cve']] = review['sha256']
    return anchors, companions


def companion_digest(anchors: dict, companions: dict) -> str:
    return (hashlib.sha256(json.dumps([anchors, companions], sort_keys=True).encode()).hexdigest()
            if anchors or companions else '')


def companion_reviews_changed(target: dict, row: dict, reviews: list[dict]) -> bool:
    parts = parse.unquote(parse.urlsplit(target['original']).path).strip('/').split('/')
    repository = archive.link_health.repository(target['original'])
    revision = parts[3] if len(parts) > 3 else ''
    anchors, companions = reviewed_companions(target, repository, revision, parts, reviews)
    return row.get('companion_digest', '') != companion_digest(anchors, companions)


def unresolved_raw_targets(targets: dict) -> dict[str, dict[str, dict]]:
    result = {}
    for key, target in targets.items():
        parts = archive.pinned_file_parts(target.get('original', ''))
        if not parts or archive.exact_blob(target):
            continue
        repository, revision, path = parts
        raw_target = {'original': target['original'], 'revision': revision, 'path': path}
        if not target.get('parent'):
            result.setdefault(key, {})[key] = raw_target
            continue
        parents = list(target.get('parents') or {}) or [target['parent']]
        for parent in parents:
            owner = targets.get(parent, {})
            if owner.get('parent') or archive.link_health.repository(owner.get('original', '')) != repository:
                continue
            result.setdefault(parent, {})[key] = raw_target
    return result


def backfill_raw_oids(raw_targets: dict, records: dict, client: GitHub, *, limit: int,
                      directory: Path = archive.RAW_OIDS_DIRECTORY) -> set[str]:
    pending = [key for key in raw_targets
               if not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(records.get(key, {}).get('oid', '')))
               and records.get(key, {}).get('next_check_at', '') <= archive.now()]
    pending.sort(key=lambda key: (records.get(key, {}).get('checked_at', ''), key))
    changed = set()
    for key in pending[:limit]:
        target = raw_targets[key]
        parts = archive.pinned_file_parts(target.get('original', ''))
        conflicted = records.get(key, {}).get('error') == 'oid-conflict'
        row = {'checked_at': archive.now()}
        if (archive.identity(target.get('original', '')) != key or not parts
                or parts[1:] != (target.get('revision'), target.get('path'))):
            row['error'] = 'invalid-raw-target'
            row['next_check_at'] = archive.after(30 * 86400)
        else:
            repository, revision, path = parts
            url = (f'https://api.github.com/repos/{repository}/contents/{parse.quote(path, safe="/")}?'
                   + parse.urlencode({'ref': revision}))
            try:
                found = client.json(url)
            except Deferred as exc:
                if changed:
                    archive.save_raw_oid_records(records, changed, directory)
                exc.changed = set(changed)
                raise
            except error.HTTPError as exc:
                row['error'] = f'github-http-{exc.code}'
                row['next_check_at'] = archive.after(7 * 86400 if exc.code in {404, 409, 422} else 86400)
                exc.close()
            except (OSError, HTTPException, EOFError, ValueError, archive.ArchiveError) as exc:
                row['error'] = type(exc).__name__
                row['next_check_at'] = archive.after(86400)
            else:
                oid = (found.get('sha') if isinstance(found, dict) and found.get('type') == 'file'
                       and found.get('path') == path else None)
                if re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(oid or '')):
                    if conflicted:
                        try:
                            body = client.read(key)
                        except Deferred as exc:
                            if changed:
                                archive.save_raw_oid_records(records, changed, directory)
                            exc.changed = set(changed)
                            raise
                        except error.HTTPError as exc:
                            row['next_check_at'] = archive.after(7 * 86400 if exc.code in {404, 409, 422} else 86400)
                            exc.close()
                        except (OSError, HTTPException, EOFError, ValueError, archive.ArchiveError):
                            row['next_check_at'] = archive.after(86400)
                        else:
                            actual = source_artifacts.git_blob_oid(body, oid)
                            if actual == oid:
                                row['oid'] = oid
                                row['recovered_at'] = row['checked_at']
                    else:
                        row['oid'] = oid
                else:
                    row['error'] = 'invalid-contents-response'
                    row['next_check_at'] = archive.after(7 * 86400)
                    if hasattr(client, 'invalid_responses'):
                        client.invalid_responses += 1
        if conflicted and 'oid' not in row:
            row['error'] = 'oid-conflict'
            row.setdefault('next_check_at', archive.after(7 * 86400))
        records[key] = row
        changed.add(key)
        archive.save_raw_oid_records(records, {key}, directory)
    return changed


def inspect(target: dict, old: dict, client: GitHub, *, file_limit=40) -> dict:
    repo = archive.link_health.repository(target['original'])
    base = f'https://api.github.com/repos/{repo}'
    parts = parse.unquote(parse.urlsplit(target['original']).path).strip('/').split('/')
    ref = parts[3] if len(parts) > 3 and parts[2] in {'blob', 'tree', 'raw'} else 'HEAD'
    commit = client.json(base + '/commits/' + parse.quote(ref, safe=''))
    revision = commit.get('sha') if isinstance(commit, dict) else None
    if not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(revision or '')):
        if hasattr(client, 'invalid'):
            client.invalid('invalid-commit-response')
        raise ValueError('invalid-commit-response')
    reviews = source_artifacts.load_reviews()
    anchor_reviews, companions = reviewed_companions(target, repo, revision, parts, reviews)
    explicit = len(parts) > 4 and parts[2] in {'blob', 'raw'}
    anchor_path = '/'.join(parts[4:]) if explicit else ''
    reviewed_paths = ({anchor_path} if anchor_reviews else set()) | set(companions)
    reviewed_blobs = {path: identity for path in reviewed_paths
                      if (identity := source_artifacts.reviewed_blob_identity(
                          repo, path, revision=revision, cves=target['cves'], reviews=reviews))
                      and identity['bytes'] > MAX_SOURCE_BYTES}
    digest = companion_digest(anchor_reviews, companions)
    compatible = MIN_SCAN_VERSION <= (old.get('scan_version') or 0) <= SCAN_VERSION and old.get('cves') == sorted(target['cves'])
    same = compatible and old.get('revision') == revision and old.get('companion_digest', '') == digest
    row = {**old} if same else {'files': [], 'checked_paths': []}
    row.update(repository=repo, original=target['original'], revision=revision,
               cves=sorted(target['cves']), checked_at=archive.now(), scan_version=SCAN_VERSION,
               companion_digest=digest)
    if same and row.get('complete') and old.get('scan_version') in {5, SCAN_VERSION}:
        row['next_check_at'] = archive.after(7 * 86400)
        return row
    scope = '/'.join(parts[4:-1]) if explicit else '/'.join(parts[4:]) if len(parts) > 4 and parts[2] == 'tree' else ''
    expression = revision + (':' + scope if scope else '')
    tree = client.json(base + '/git/trees/' + parse.quote(expression, safe='') + ('' if explicit else '?recursive=1'))
    if (not isinstance(tree, dict) or not isinstance(tree.get('tree'), list)
            or tree.get('truncated') is not False):
        if hasattr(client, 'invalid'):
            client.invalid('incomplete-github-tree')
        raise ValueError('incomplete-github-tree')
    if scope:
        tree['tree'] = [{**entry, 'path': scope + '/' + entry['path']} for entry in tree['tree']]
    readme = ''
    if len(tree['tree']) > 100 and not explicit:
        names = {scope.lower() + '/' + name if scope else name for name in README_NAMES}
        for readme_entry in tree['tree']:
            if readme_entry.get('path', '').lower() not in names or not 0 < readme_entry.get('size', 0) <= MAX_SOURCE_BYTES:
                continue
            raw = f'https://raw.githubusercontent.com/{repo}/{revision}/{parse.quote(readme_entry["path"], safe="/")}'
            body = client.read(raw)
            oid = source_artifacts.git_blob_oid(body, str(readme_entry.get('sha') or ''))
            if oid != readme_entry.get('sha'):
                raise ValueError('readme-hash-mismatch')
            readme += '\n' + body.decode('utf-8', 'replace')
    entries = candidate_paths(tree['tree'], target, readme, reviewed_blobs)
    by_path = {entry['path']: entry for entry in entries}
    for path, expected in sorted(companions.items()):
        entry = by_path.setdefault(path, {'path': path})
        entry['companion_reviews'] = expected
    entries = list(by_path.values())
    for entry in entries:
        if entry['path'] in reviewed_blobs:
            entry['reviewed_blob'] = reviewed_blobs[entry['path']]
    collection = len({cve for entry in tree['tree'] for cve in source_artifacts.identity_cves(entry.get('path', ''))}) > 5
    if compatible and not same and old.get('revision') != revision:
        previous = {f['path']: f for f in old.get('files', [])}
        row['files'] = [{**previous[e['path']], 'revision': previous[e['path']].get('revision', old['revision'])}
                        for e in entries if 'sha' in e and e['path'] in previous and previous[e['path']]['oid'] == e['sha']]
        previous_oids = {**{path: f['oid'] for path, f in previous.items()}, **old.get('checked_oids', {})}
        row['checked_oids'] = {e['path']: e['sha'] for e in entries
                               if 'sha' in e and previous_oids.get(e['path']) == e['sha']}
        row['checked_paths'] = sorted(row['checked_oids'])
    checked = set(row.get('checked_paths', []))
    checked_oids = dict(row.get('checked_oids', {}))
    failed = dict(row.get('failed_paths', {}))
    remaining = [entry for entry in entries if entry['path'] not in checked]
    previous_files = {entry['path']: entry for entry in old.get('files', [])}
    for entry in remaining[:file_limit]:
        path = entry['path']
        reviewed_blob = entry.get('reviewed_blob')
        if 'companion_reviews' in entry and anchor_path not in checked:
            break
        raw = f'https://raw.githubusercontent.com/{repo}/{revision}/{parse.quote(path, safe="/")}'
        try:
            if 'companion_reviews' in entry:
                contents = client.json(base + '/contents/' + parse.quote(path, safe='/') + '?'
                                       + parse.urlencode({'ref': revision}))
                maximum = reviewed_blob['bytes'] if reviewed_blob else MAX_SOURCE_BYTES
                if (not isinstance(contents, dict) or contents.get('type') != 'file'
                        or contents.get('path') != path or not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(contents.get('sha', '')))
                        or not isinstance(contents.get('size'), int) or not 0 < contents['size'] <= maximum):
                    if hasattr(client, 'invalid'):
                        client.invalid('invalid-contents-response')
                    raise ValueError('invalid-contents-response')
                entry['sha'] = contents['sha']
                entry['size'] = contents['size']
            if reviewed_blob:
                if (entry.get('sha') != reviewed_blob['git_oid']
                        or entry.get('size') != reviewed_blob['bytes']):
                    row.update(error='source-review-identity-mismatch', complete=False)
                    failed[path] = 'source-review-identity-mismatch'
                    continue
                body = None
            else:
                body = client.read(raw)
        except Deferred as exc:
            row.update(error=str(exc), complete=False, checked_paths=sorted(checked), checked_oids=checked_oids,
                       failed_paths=failed, candidate_files=len(entries), next_check_at=archive.after(3600))
            exc.partial = row
            raise
        except (OSError, HTTPException, EOFError, ValueError, archive.ArchiveError) as exc:
            if failed.get(path) not in INTEGRITY_ERRORS:
                failed[path] = type(exc).__name__
            continue
        oid = (reviewed_blob['git_oid'] if reviewed_blob else
               source_artifacts.git_blob_oid(body, str(entry.get('sha') or '')))
        if oid != entry.get('sha'):
            row.update(error='source-hash-mismatch', complete=False)
            failed[path] = 'source-hash-mismatch'
            continue
        expected_reviews = (entry['companion_reviews'] if 'companion_reviews' in entry else
                            anchor_reviews if path == anchor_path else {})
        if body is not None and expected_reviews and any(hashlib.sha256(body).hexdigest() != expected
                                    for expected in expected_reviews.values()):
            row.update(error='source-review-hash-mismatch', complete=False)
            failed[path] = 'source-review-hash-mismatch'
            continue
        # Published file links have already passed artifact validation.
        named = source_artifacts.identity_cves(path)
        associated = (set(reviewed_blob['cves']) if reviewed_blob else
                      set(entry['companion_reviews']) if 'companion_reviews' in entry else
                      set(anchor_reviews) if explicit and path == anchor_path and anchor_reviews else
                      named or set(target['cves']))
        if body is not None and collection and not explicit and not named:
            associated = source_artifacts.identity_cves(body.decode('utf-8', 'replace'))
        scoped = set(target['cves']) & associated
        cves = [cve for cve in scoped if reviewed_blob or explicit or
                releases.qualifying_content(repo, cve, path, body, reviews, related_cves=named)]
        if cves:
            selected = {'path': path, 'oid': oid,
                        'bytes': reviewed_blob['bytes'] if reviewed_blob else len(body),
                        'cves': sorted(cves)}
            previous = previous_files.get(path, {})
            prior_revision = previous.get('revision', old.get('revision', ''))
            if previous.get('oid') == oid and re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', prior_revision) and prior_revision != revision:
                selected['revision'] = prior_revision
            row['files'].append(selected)
        checked.add(path)
        checked_oids[path] = oid
        failed.pop(path, None)
    row['checked_paths'] = sorted(checked)
    row['checked_oids'] = checked_oids
    row['failed_paths'] = failed
    row['complete'] = not failed and all(entry['path'] in checked for entry in entries)
    row['candidate_files'] = len(entries)
    row['next_check_at'] = archive.after(7 * 86400 if row['complete'] else 3600 if failed else 300)
    if row['complete']:
        row.pop('error', None)
    return row


def save(path: Path, payload: dict):
    from sync_repo_metadata import save as atomic_save
    atomic_save(path, payload)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--limit', type=int, default=100)
    parser.add_argument('--requests', type=int, default=800)
    parser.add_argument('--max-seconds', type=int, default=600)
    parser.add_argument('--min-year', type=int, default=2026)
    parser.add_argument('--manifest', type=Path, default=MANIFEST)
    parser.add_argument('--raw-oids', action='store_true', help='Backfill exact OIDs for legacy pinned raw URLs')
    parser.add_argument('--raw-oids-directory', type=Path, default=archive.RAW_OIDS_DIRECTORY)
    parser.add_argument('--url', action='append', help='Inspect specific published repository URLs')
    args = parser.parse_args()
    if min(args.limit, args.requests, args.max_seconds) < 1:
        parser.error('Run limits must be positive')
    token = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN') or ''
    if not token:
        parser.error('GITHUB_TOKEN is required for bounded source discovery')
    inventory = archive.inventory(args.min_year)
    if args.raw_oids:
        grouped = unresolved_raw_targets(inventory)
        if args.url:
            parents = {archive.identity(url) for url in args.url}
            if parents - grouped.keys():
                parser.error('Requested URL has no unresolved historical raw targets')
            grouped = {key: grouped[key] for key in parents}
        raw_targets = {key: row for rows in grouped.values() for key, row in rows.items()}
        records = archive.load_raw_oid_records(args.raw_oids_directory)
        client = GitHub(token, args.requests, args.max_seconds)
        service_failed = False
        changed = set()
        try:
            changed = backfill_raw_oids(raw_targets, records, client, limit=args.limit,
                                        directory=args.raw_oids_directory)
        except Deferred as exc:
            changed = getattr(exc, 'changed', set())
            print(f'Raw OID backfill paused: {exc}', flush=True)
            service_failed = str(exc) == 'github-http-401' or str(exc).startswith('github-http-5')
        if changed:
            archive.save_raw_oid_records(records, changed, args.raw_oids_directory)
        resolved = sum(bool(re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(records.get(key, {}).get('oid', ''))))
                       for key in raw_targets)
        malformed_batch = bool(client.invalid_responses) and not any(
            re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(records.get(key, {}).get('oid', ''))) for key in changed)
        print(json.dumps({'targets': len(raw_targets), 'resolved': resolved,
                          'remaining': len(raw_targets) - resolved, 'processed': len(changed)}))
        return int(service_failed or malformed_batch
                   or bool(client.transport_failures and not client.successful_responses))
    payload = json.loads(args.manifest.read_text()) if args.manifest.exists() else {'version': 1, 'repositories': {}}
    manifests = payload['repositories']
    payload['repositories'] = manifests = {k: r for k, r in manifests.items() if repository_source(k)}
    targets = {k: r for k, r in inventory.items()
               if not r.get('parent') and repository_source(r['original'])
               and not archive.link_health.unavailable(r['original'])}
    if args.url:
        keys = {archive.identity(url) for url in args.url}
        if keys - targets.keys():
            parser.error('Requested URL is not an available published repository')
        targets = {key: targets[key] for key in keys}
    reviews = source_artifacts.load_reviews()
    due = {key: {**row, 'next_check_at': ''}
           if (not row.get('error') and (row.get('scan_version', SCAN_VERSION) not in {5, SCAN_VERSION}
                                         or key in targets and companion_reviews_changed(targets[key], row, reviews)))
           else row for key, row in manifests.items()}
    queue = archive.select_targets(targets, due)
    client = GitHub(token, args.requests, args.max_seconds)
    service_failed = False
    integrity_failed = False
    for count, key in enumerate(queue[:args.limit], 1):
        old = manifests.get(key, {})
        try:
            manifests[key] = inspect(targets[key], old, client)
        except Deferred as exc:
            manifests[key] = getattr(exc, 'partial', {**old, 'checked_at': archive.now(), 'error': str(exc),
                                                      'next_check_at': archive.after(3600)})
            integrity_failed |= (manifests[key].get('error') in INTEGRITY_ERRORS
                                 or any(reason in INTEGRITY_ERRORS
                                        for reason in manifests[key].get('failed_paths', {}).values()))
            save(args.manifest, payload)
            print(f'Source discovery paused: {exc}', flush=True)
            service_failed = str(exc) == 'github-http-401' or str(exc).startswith('github-http-5')
            break
        except (OSError, HTTPException, EOFError, ValueError, KeyError, archive.ArchiveError) as exc:
            manifests[key] = {**old, 'checked_at': archive.now(), 'next_check_at': archive.after(86400),
                              'error': type(exc).__name__}
            integrity_failed |= str(exc) in INTEGRITY_ERRORS
        integrity_failed |= (manifests[key].get('error') in INTEGRITY_ERRORS
                             or any(reason in INTEGRITY_ERRORS
                                    for reason in manifests[key].get('failed_paths', {}).values()))
        save(args.manifest, payload)
        print(f'{count}: {key}: {len(manifests[key].get("files", []))} source files; '
              f'{"complete" if manifests[key].get("complete") else "pending"}', flush=True)
        if client.remaining <= 0 or time.monotonic() >= client.deadline:
            break
    print(json.dumps({'repositories': len(manifests), 'files': sum(len(r.get('files', [])) for r in manifests.values())}))
    return int(service_failed or integrity_failed or bool(client.invalid_responses)
               or bool(client.transport_failures and not client.successful_responses))


if __name__ == '__main__':
    raise SystemExit(main())
