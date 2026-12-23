#!/usr/bin/env python3
"""Resumable Wayback lookup/capture of published PoC pages and source artifacts."""
from __future__ import annotations

import argparse
import copy
import functools
import gzip
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
import zlib
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from pathlib import Path
from urllib import error, parse, request

import link_health
import source_artifacts

ROOT = Path(__file__).resolve().parents[1]
DIRECTORY = ROOT / 'index' / 'archives'
RAW_OIDS_DIRECTORY = DIRECTORY / 'raw-oids'
API = 'https://web.archive.org/save'
AVAILABILITY = 'https://archive.org/wayback/available'
AGENT = 'pocindex/1.0 (+https://pocindex.io)'
CAPTURE_INTERVAL = 30
PENDING_INTERVAL = 5
DEFAULT_REPLAY_BYTES = 2_000_000
HASH_CHUNK_BYTES = 1024 * 1024
REPLAY_LOCK = threading.Lock()
LAST_REPLAY = 0.0
REVIEW_INTEGRITY_FAILURES = {
    'source-review-hash-mismatch',
    'source-review-identity-mismatch',
}


def now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def public_url(url: str) -> bool:
    try:
        p = parse.urlsplit(url)
        if (p.scheme not in {'http', 'https'} or not p.hostname or p.username or p.password
                or p.port not in {None, 80, 443} or any(c.isspace() for c in url)):
            return False
        host = p.hostname.lower()
        if '.' not in host or host.endswith(('.localhost', '.local', '.internal')):
            return False
        try:
            return ipaddress.ip_address(host).is_global
        except ValueError:
            return True
    except (ValueError, TypeError):
        return False


def identity(url: str) -> str:
    return link_health.url_key(url)


def pinned_file(url: str) -> bool:
    return pinned_file_parts(url) is not None


def pinned_file_parts(url: str) -> tuple[str, str, str] | None:
    parsed = parse.urlsplit(url)
    parts = parse.unquote(parsed.path).strip('/').split('/')
    if (parsed.hostname != 'raw.githubusercontent.com' or len(parts) < 4
            or not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', parts[2])
            or any(part in {'', '.', '..'} for part in parts[3:])):
        return None
    return '/'.join(parts[:2]), parts[2], '/'.join(parts[3:])


def exact_blob(row: dict) -> str | None:
    blobs = row.get('expected_blobs', ())
    if not row.get('strict_blobs') or not isinstance(blobs, (list, tuple, set)):
        return None
    if not blobs or not all(isinstance(blob, str) and re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', blob) for blob in blobs):
        return None
    valid = set(blobs)
    return next(iter(valid)) if len(valid) == 1 else None


@functools.cache
def _reviewed_source_rows() -> tuple[dict, ...]:
    from source_artifacts import load_reviews
    return tuple(load_reviews())


@functools.cache
def reviewed_replay_identity(original: str, expected: str) -> dict | None:
    from source_artifacts import reviewed_blob_identity
    parts = pinned_file_parts(original)
    if not parts or not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', expected):
        return None
    repository, revision, path = parts
    return reviewed_blob_identity(repository, path, revision=revision, oid=expected,
                                  reviews=_reviewed_source_rows())


def snapshot_url(url: str, stamp: str) -> str:
    if not re.fullmatch(r'\d{14}', stamp) or not public_url(url):
        raise ValueError('Invalid Wayback capture identity')
    datetime.strptime(stamp, '%Y%m%d%H%M%S')
    return f'https://web.archive.org/web/{stamp}/{parse.urldefrag(url).url}'


def valid_snapshot(row: dict, *, legacy_slash: bool = False) -> bool:
    snap = row.get('snapshot') or {}
    try:
        p = parse.urlsplit(snap.get('url', ''))
        match = re.fullmatch(r'/web/(\d{14})/(https?://.+)', p.path + ('?' + p.query if p.query else ''))
        return bool(p.scheme == 'https' and p.netloc == 'web.archive.org' and match
                    and snap.get('timestamp') == match[1]
                    and snapshot_url(match[2], match[1]) == snap['url']
                    and (not row.get('original') or equivalent(match[2], row['original'], legacy_slash=legacy_slash))
                    and snap.get('verified_at')
                    and ('blob' not in snap or bool(re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(snap['blob'])))))
    except (ValueError, TypeError):
        return False


def load_records(directory: Path = DIRECTORY) -> dict:
    rows = {}
    for path in sorted(directory.glob('[0-9a-f][0-9a-f].json')):
        payload = json.loads(path.read_text())
        if payload.get('version') != 1 or not isinstance(payload.get('entries'), dict):
            raise ValueError(f'Invalid archive shard: {path}')
        for key, row in payload['entries'].items():
            if not isinstance(row, dict) or identity(row.get('original', '')) != key or not public_url(key):
                raise ValueError(f'Invalid archive record: {path}')
            # Keep older slash-aliased evidence readable, but never publish it.
            if row.get('snapshot') and not valid_snapshot(row, legacy_slash=True):
                raise ValueError(f'Invalid archive snapshot: {path}')
            rows[key] = row
    return rows


def save_records(rows: dict, changed: set[str], directory: Path = DIRECTORY) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    shards = {hashlib.sha256(key.encode()).hexdigest()[:2] for key in changed}
    for shard in sorted(shards):
        entries = {k: v for k, v in sorted(rows.items()) if hashlib.sha256(k.encode()).hexdigest()[:2] == shard}
        with tempfile.NamedTemporaryFile('w', dir=directory, delete=False) as handle:
            json.dump({'version': 1, 'entries': entries}, handle, sort_keys=True, separators=(',', ':'))
            handle.write('\n')
            temporary = Path(handle.name)
        temporary.replace(directory / (shard + '.json'))


def load_source_manifests() -> dict:
    path = DIRECTORY / 'sources.json'
    return json.loads(path.read_text()).get('repositories', {}) if path.exists() else {}


def reviewed_parent_hash_failures(manifests: dict) -> set[tuple[str, str, str]]:
    from source_artifacts import load_reviews

    reviewed = defaultdict(set)
    primaries = defaultdict(set)
    for review in load_reviews():
        scope = (review['repository'].casefold(), review['revision'], review['cve'])
        reviewed[scope].add(review['path'])
        if not review.get('companion_only'):
            primaries[scope].add(review['path'])
    result = set()
    for key, manifest in manifests.items():
        failed = {path for path, reason in manifest.get('failed_paths', {}).items()
                  if reason in REVIEW_INTEGRITY_FAILURES}
        if not failed:
            continue
        repository = str(manifest.get('repository', ''))
        revision = manifest.get('revision', '')
        original = manifest.get('original', '')
        if not repository or not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', revision) or not isinstance(original, str):
            continue
        parsed = parse.urlsplit(original)
        pinned = re.fullmatch(r'/([^/]+/[^/]+)/(?:blob|raw)/([0-9a-f]{40}(?:[0-9a-f]{24})?)/(.+)',
                              parse.unquote(parsed.path))
        if (identity(original) != key or parsed.hostname not in {'github.com', 'www.github.com'}
                or not pinned or pinned[1].casefold() != repository.casefold() or pinned[2] != revision):
            continue
        for cve in manifest.get('cves', []):
            scope = (repository.casefold(), revision, cve)
            if pinned[3] not in primaries[scope]:
                continue
            result.update((repository.casefold(), revision, path)
                          for path in failed if path in reviewed[scope])
    return result


def reviewed_hash_failed(manifests: dict, repository: str, revision: str, path: str,
                         parent_failures: set[tuple[str, str, str]] | None = None) -> bool:
    """An exact reviewed parent failed byte verification at this immutable revision."""
    suffix = f'{revision}/{parse.quote(path, safe="/")}'
    for url in (f'https://github.com/{repository}/blob/{suffix}',
                f'https://raw.githubusercontent.com/{repository}/{suffix}',
                f'https://github.com/{repository}'):
        manifest = manifests.get(identity(url), {})
        if (manifest.get('revision') == revision
                and str(manifest.get('repository', '')).casefold() == repository.casefold()
                and manifest.get('failed_paths', {}).get(path) in REVIEW_INTEGRITY_FAILURES):
            return True
    failures = reviewed_parent_hash_failures(manifests) if parent_failures is None else parent_failures
    return (repository.casefold(), revision, path) in failures


def load_raw_oid_records(directory: Path = RAW_OIDS_DIRECTORY) -> dict:
    result = {}
    if not directory.exists():
        return result
    for path in sorted(directory.glob('[0-9a-f][0-9a-f].json')):
        payload = json.loads(path.read_text())
        if payload.get('version') != 1 or not isinstance(payload.get('entries'), dict):
            raise ValueError(f'Invalid raw OID shard: {path}')
        for key, row in payload['entries'].items():
            if (not isinstance(row, dict) or identity(key) != key or not pinned_file(key)
                    or row.get('oid') and not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(row['oid']))
                    or any(field in row and not isinstance(row[field], str)
                           for field in ('checked_at', 'next_check_at', 'error', 'recovered_at'))
                    or row.get('recovered_at') and (row['recovered_at'] != row.get('checked_at')
                                                     or not row.get('oid') or row.get('error'))):
                raise ValueError(f'Invalid raw OID record: {path}')
            result[key] = row
    return result


def load_raw_oids(directory: Path = RAW_OIDS_DIRECTORY) -> dict:
    return {key: None if row.get('error') == 'oid-conflict' else row['oid']
            for key, row in load_raw_oid_records(directory).items()
            if row.get('error') == 'oid-conflict'
            or re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(row.get('oid', '')))}


def save_raw_oid_records(records: dict, changed: set[str], directory: Path = RAW_OIDS_DIRECTORY) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    shards = {hashlib.sha256(key.encode()).hexdigest()[:2] for key in changed}
    for shard in sorted(shards):
        entries = {key: row for key, row in sorted(records.items())
                   if hashlib.sha256(key.encode()).hexdigest()[:2] == shard}
        with tempfile.NamedTemporaryFile('w', dir=directory, delete=False) as handle:
            json.dump({'version': 1, 'entries': entries}, handle, sort_keys=True, indent=2)
            handle.write('\n')
            temporary = Path(handle.name)
        temporary.replace(directory / (shard + '.json'))


def source_selection(row: dict, parent: str, manifests: dict, raw_oids: dict | None = None,
                     reviewed: dict | None = None,
                     parent_failures: set[tuple[str, str, str]] | None = None) -> dict | None:
    manifest = manifests.get(parent, {})
    parts = pinned_file_parts(row['original'])
    if not parts:
        return None
    repo, revision, path = parts
    if reviewed_hash_failed(manifests, repo, revision, path, parent_failures):
        return {}
    raw_oids = load_raw_oids() if raw_oids is None else raw_oids
    key = identity(row['original'])
    if key in raw_oids and raw_oids[key] is None:
        return {}
    raw_oid = raw_oids.get(key)
    authoritative = bool(re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(raw_oid or '')))
    reviewed = reviewed_primary_sources() if reviewed is None and not manifest else reviewed
    approved = {cve for cve in row.get('cves', []) if (reviewed or {}).get((cve, identity(parent))) == key}
    if not manifest and approved:
        root = manifests.get(identity(f'https://github.com/{repo}'), {})
        if (root.get('complete') and root.get('scan_version', 0) >= 3
                and str(root.get('repository', '')).casefold() == repo.casefold()):
            selected = next((entry for entry in root.get('files', [])
                             if entry.get('path') == path
                             and (entry.get('revision') or root.get('revision')) == revision
                             and set(entry.get('cves', [])) & approved
                             and re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(entry.get('oid', '')))), None)
            if selected:
                if authoritative and selected['oid'] != raw_oid:
                    return {}
                return {**selected, 'cves': sorted(set(selected['cves']) & approved),
                        'oid': raw_oid if authoritative else selected['oid']}
    if manifest.get('complete') and manifest.get('scan_version', 0) >= 3:
        same_blob = manifest.get('checked_oids', {}).get(path) in row.get('expected_blobs', [])
        if manifest.get('revision') == revision or same_blob:
            selected = next((entry for entry in manifest.get('files', []) if entry['path'] == path), {})
            if not selected or (authoritative and selected.get('oid') and selected['oid'] != raw_oid):
                return {}
            return {**selected, 'oid': raw_oid} if authoritative else selected
    if authoritative:
        return {'path': path, 'oid': raw_oid, 'cves': row.get('cves', [])}
    return None


def canonical_release_date(row: dict) -> str | None:
    import releases
    return row.get('released') if 'released' in row else releases.date_release(row)[0]


def release_bounds(rows: list[dict], *, skew_minutes: int = 5) -> dict:
    import releases
    bounds = defaultdict(dict)
    for row in rows:
        moment = releases.timestamp(releases.date_release(row)[0])
        if moment is None and row.get('pending') and row.get('repo'):
            moment = releases.timestamp(row.get('created'))
        bound = (moment - timedelta(minutes=skew_minutes)).strftime('%Y%m%d%H%M%S') if moment else ''
        key, cve = identity(row['url']), row['cve']
        bounds[key][cve] = max(bounds[key].get(cve, ''), bound)
    return bounds


def parent_repository_matches(rows: dict, parent: str, expected: object) -> bool:
    """Reject child captures tied to a known different repository incarnation."""
    parent_row = rows.get(identity(parent), {})
    if parent_row.get('repository_replaced'):
        return False
    recorded = parent_row.get('repo_id')
    return not expected or not recorded or str(expected) == str(recorded)


def verified_snapshots(row: dict) -> list[dict]:
    return [snap for name in ('snapshot', 'latest_snapshot')
            if (snap := row.get(name)) and valid_snapshot({'original': row.get('original'), 'snapshot': snap})]


def best_snapshot(row: dict) -> dict | None:
    return max(verified_snapshots(row), key=lambda snap: snap['timestamp'], default=None)


def publishable_snapshots(row: dict) -> list[dict]:
    if row.get('repository_replaced'):
        return []
    snapshots = [snap for snap in verified_snapshots(row)
                 if not link_health.unavailable(snap['url'])]
    if not pinned_file(row.get('original', '')):
        return snapshots
    return [snap for snap in snapshots if snapshot_proven(row, snap, row)]


def best_publishable_snapshot(row: dict, raw_oids: dict | None = None) -> dict | None:
    if raw_oids is not None and pinned_file(row.get('original', '')):
        key = identity(row['original'])
        if key in raw_oids and raw_oids[key] is None:
            return None
        oid = raw_oids.get(key)
        if re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(oid or '')):
            target = {'original': row['original'], 'expected_blobs': [oid], 'strict_blobs': True}
            return proven_snapshot(row, target)
    return max(publishable_snapshots(row), key=lambda snap: snap['timestamp'], default=None)


def snapshot_proven(row: dict, snap: dict, target: dict) -> bool:
    expected = exact_blob(target)
    stamped = snap.get('blob')
    if stamped:
        return bool(re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(stamped)) and (not expected or stamped == expected))
    # Existing strict single-OID rows were replay-verified under that target.
    # A later target may not inherit that proof without an explicit replay.
    return bool(expected and not row.get('proof_required') and exact_blob(row) == expected)


def proven_snapshot(row: dict, target: dict) -> dict | None:
    if row.get('repository_replaced'):
        return None
    snapshots = [snap for snap in verified_snapshots(row)
                 if not link_health.unavailable(snap['url'])]
    if not pinned_file(target.get('original', row.get('original', ''))):
        return max(snapshots, key=lambda snap: snap['timestamp'], default=None)
    return max((snap for snap in snapshots if snapshot_proven(row, snap, target)),
               key=lambda snap: snap['timestamp'], default=None)


def rejected_replay(row: dict, target: dict) -> bool:
    snap = best_snapshot(row)
    return bool(snap and row.get('rejected_replay') == {'url': snap['url'], 'oid': exact_blob(target)})


def replayable_snapshot(row: dict, target: dict) -> dict | None:
    if row.get('repository_replaced'):
        return None
    snap = max((snap for snap in verified_snapshots(row)
                if not link_health.unavailable(snap['url'])),
               key=lambda snap: snap['timestamp'], default=None)
    if (not snap or snap.get('timestamp') == row.get('expired_capture')
            or proven_snapshot(row, target) or rejected_replay(row, target)):
        return None
    return snap


def merge_verified_snapshots(winner: dict, other: dict) -> None:
    original = winner.get('original')
    expected = exact_blob(winner)
    submitted_at = max(winner.get('submitted_at', ''), other.get('submitted_at', ''))
    if submitted_at:
        winner['submitted_at'] = submitted_at
    submissions = [budget for row in (winner, other)
                   if isinstance((budget := row.get('submissions')), dict)
                   and isinstance(budget.get('date'), str)
                   and isinstance(budget.get('count'), int)]
    if submissions:
        winner['submissions'] = copy.deepcopy(max(
            submissions, key=lambda budget: (budget['date'], budget['count'])))
    proof_required = (winner.get('proof_required') or other.get('proof_required')
                      or expected and any(
                          snap and not snap.get('blob') and exact_blob(source) != expected
                          for source in (winner, other) for name in ('snapshot', 'latest_snapshot')
                          if (snap := source.get(name))))
    captures = {}
    for row in (other, winner):
        for name in ('snapshot', 'latest_snapshot'):
            snap = row.get(name)
            if not snap or not valid_snapshot({'original': original, 'snapshot': snap}):
                continue
            previous = captures.get(snap['url'])
            if (previous is None or (bool(snap.get('blob')), snap.get('verified_at', '')) >
                    (bool(previous.get('blob')), previous.get('verified_at', ''))):
                captures[snap['url']] = snap
    winner.pop('snapshot', None)
    winner.pop('latest_snapshot', None)
    if captures:
        ordered = sorted(captures.values(), key=lambda snap: snap['timestamp'])
        retained = [ordered[0]]
        if len(ordered) > 1:
            retained.append(ordered[-1])
        if pinned_file(original or '') and not any(
                re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(snap.get('blob', '')))
                and (not expected or snap['blob'] == expected) for snap in retained):
            proven = [snap for snap in ordered
                      if re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(snap.get('blob', '')))
                      and (not expected or snap['blob'] == expected)]
            if proven:
                retained[0] = proven[-1]
                retained.sort(key=lambda snap: snap['timestamp'])
        winner['snapshot'] = retained[0]
        if len(retained) > 1:
            winner['latest_snapshot'] = retained[-1]
    if proof_required and any(not snap.get('blob') for snap in captures.values()):
        winner['proof_required'] = expected or proof_required
    else:
        winner.pop('proof_required', None)
    if not captures and winner.get('status') == 'available':
        winner.update(status='retry', next_check_at='')


def set_capture_bounds(key: str, target: dict, bounds: dict) -> None:
    parents = list(target.get('parents') or {}) or ([target['parent']] if target.get('parent') else [key])
    if key in bounds and key not in parents:
        parents.append(key)
    relevant = [bounds[parent][cve] for parent in parents for cve in target['cves']
                if cve in bounds.get(parent, {})]
    dates = [date for date in relevant if date]
    for field in ('not_before', 'recapture_after'):
        target.pop(field, None)
    if dates:
        target['recapture_after'] = datetime.strptime(max(dates), '%Y%m%d%H%M%S').strftime('%Y-%m-%dT%H:%M:%SZ')
        if len(dates) == len(relevant):
            target['not_before'] = datetime.strptime(min(dates), '%Y%m%d%H%M%S').strftime('%Y-%m-%dT%H:%M:%SZ')


def pinned_release_targets(rows: list[dict], manifests: dict, raw_oids: dict) -> dict:
    targets = {}
    for row in rows:
        parsed = parse.urlsplit(row.get('url', ''))
        pinned = re.fullmatch(r'/([^/]+/[^/]+)/(?:blob|raw)/([0-9a-f]{40}(?:[0-9a-f]{24})?)/(.+)',
                              parse.unquote(parsed.path))
        if (parsed.hostname not in {'github.com', 'www.github.com'} or not pinned
                or any(part in {'', '.', '..'} for part in pinned[3].split('/'))
                or not re.fullmatch(r'CVE-\d{4}-\d{4,}', row.get('cve', ''))):
            continue
        repository, revision, path = pinned.groups()
        raw = f'https://raw.githubusercontent.com/{repository}/{revision}/{parse.quote(path, safe="/")}'
        key, parent = identity(raw), identity(row['url'])
        if key in raw_oids:
            blob = raw_oids[key]
        else:
            manifest = manifests.get(parent, {})
            file = next((file for file in manifest.get('files', []) if file.get('path') == path), {})
            if (manifest.get('complete') and manifest.get('scan_version', 0) >= 3
                    and str(manifest.get('repository', '')).casefold() == repository.casefold()
                    and manifest.get('revision') == revision and row['cve'] in file.get('cves', [])):
                blob = file.get('oid')
            else:
                history = row.get('history_blobs', {})
                blob = (history.get(path) if row.get('commit_verified') and row.get('sha') == revision
                        and isinstance(history, dict) else None)
        if not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(blob or '')):
            continue
        target = targets.setdefault(key, {'original': raw, 'cves': [], 'parent': parent,
                                          'parent_original': row['url'], 'parents': {},
                                          'expected_blobs': [blob], 'strict_blobs': True})
        if target['expected_blobs'] != [blob]:
            targets.pop(key, None)
            continue
        target['parents'][parent] = row['url']
        if row['cve'] not in target['cves']:
            target['cves'].append(row['cve'])
    return targets


def reassociate_verified_sources(records: dict, targets: dict) -> tuple[dict, set[str]]:
    result = dict(records)
    changed = set()
    for key, target in targets.items():
        row = result.get(key)
        row_parts = pinned_file_parts(row.get('original', '')) if row else None
        target_parts = pinned_file_parts(target.get('original', ''))
        if (not row or not target.get('parent') or not exact_blob(target)
                or not row_parts or not target_parts or row_parts[0].casefold() != target_parts[0].casefold()
                or row_parts[1:] != target_parts[1:]
                or not proven_snapshot(row, target)):
            continue
        updated = copy.deepcopy(row)
        parents = dict(updated.get('parents') or ({updated['parent']: updated.get('parent_original', updated['parent'])}
                                                  if updated.get('parent') else {}))
        parents.update(target.get('parents') or {target['parent']: target.get('parent_original', target['parent'])})
        updated.update(parent=target['parent'],
                       parent_original=target.get('parent_original', target['parent']),
                       parents=parents,
                       cves=sorted(set(updated.get('cves', [])) | set(target.get('cves', []))))
        if updated != row:
            result[key] = updated
            changed.add(key)
    return result, changed


def scoped_source_exclusions() -> dict[tuple[str, str], set[str]]:
    from source_artifacts import exclusion_rows
    excluded = defaultdict(set)
    for row in exclusion_rows():
        if row.get('revision_scoped'):
            excluded[(row['repository'].lower(), row['revision'])].add(row['cve'])
    return excluded


def revision_excluded_cves(url: str, scoped: dict[tuple[str, str], set[str]]) -> set[str]:
    from source_artifacts import pinned_revision
    repository, revision = link_health.repository(url), pinned_revision(url)
    return scoped.get((repository, revision), set()) if repository and revision else set()


def published_snapshots(records: dict | None = None, allowed: set | None = None, *, manifests: dict | None = None,
                        release_rows: list[dict] | None = None, raw_oids: dict | None = None) -> dict:
    rows = load_records() if records is None else records
    manifests = load_source_manifests() if manifests is None else manifests
    raw_oids = load_raw_oids() if raw_oids is None else raw_oids
    if release_rows is None and records is None:
        release_rows = eligible_ledger()
    if release_rows is not None:
        rows, _ = reassociate_verified_sources(rows, pinned_release_targets(release_rows, manifests, raw_oids))
    bounds = release_bounds(release_rows) if release_rows is not None else None
    repo_ids = {(identity(release['url']), release['cve']): str(release['repo'])
                for release in release_rows or [] if release.get('repo')}
    scoped = scoped_source_exclusions()
    reviewed = reviewed_primary_sources()
    parent_failures = reviewed_parent_hash_failures(manifests)
    result = {}
    for key, row in rows.items():
        parts = pinned_file_parts(row['original'])
        if parts and reviewed_hash_failed(manifests, *parts, parent_failures):
            continue
        parents = row.get('parents') or ({row['parent']: row.get('parent_original', row['parent'])} if row.get('parent') else {})
        selections = ({parent: source_selection(row, parent, manifests, raw_oids, reviewed, parent_failures)
                       for parent in parents} if parts else {})
        selected_oids = {selected['oid'] for selected in selections.values()
                         if selected and re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(selected.get('oid', '')))}
        if len(selected_oids) > 1:
            continue
        captured = best_publishable_snapshot(row, raw_oids)
        if selected_oids:
            selected_oid = next(iter(selected_oids))
            captured = proven_snapshot(row, {'original': row['original'],
                                             'expected_blobs': [selected_oid], 'strict_blobs': True})
        excluded = revision_excluded_cves(row['original'], scoped)
        if parents and pinned_file(row['original']):
            parents = {parent: original for parent, original in parents.items()
                       if selections[parent] != {}}
            if not parents and (allowed is None or key not in allowed):
                continue
        if not captured or allowed is not None and key not in allowed and not (parents.keys() & allowed):
            continue
        snap = {k: captured[k] for k in ('url', 'timestamp')}
        direct_cves = (sorted(cve for cve, bound in bounds.get(key, {}).items()
                              if snap['timestamp'] >= bound
                              and (not repo_ids.get((key, cve)) or not row.get('repo_id')
                                   or repo_ids[(key, cve)] == str(row['repo_id'])))
                       if bounds is not None else row.get('cves', []))
        direct_cves = [cve for cve in direct_cves if cve not in excluded]
        file_cves = set()
        for parent_key, original in parents.items():
            if allowed is not None and parent_key not in allowed:
                continue
            selection = selections.get(parent_key)
            cves = selection.get('cves', row.get('cves', [])) if selection else row.get('cves', [])
            parent = rows.get(parent_key, {}).get('original') or original
            parent_excluded = revision_excluded_cves(parent, scoped)
            cves = [cve for cve in cves if cve not in excluded and cve not in parent_excluded]
            if (excluded or parent_excluded) and not cves:
                continue
            if bounds is not None:
                cves = sorted(cve for cve in cves if cve in bounds.get(parent_key, {})
                              and snap['timestamp'] >= bounds[parent_key][cve]
                              and parent_repository_matches(rows, parent_key,
                                                            repo_ids.get((parent_key, cve))))
                if not cves:
                    continue
            file_cves.update(cves)
            result.setdefault(parent, {}).setdefault('files', []).append({'original': row['original'], **snap,
                                                                         'cves': cves})
        visible_cves = sorted(set(direct_cves) | file_cves)
        if visible_cves or (bounds is None and not excluded):
            result.setdefault(row['original'], {}).update(snap, cves=visible_cves)
    for original, value in list(result.items()):
        if not pinned_file(original):
            for file in value.get('files', []):
                if allowed is not None and identity(file['original']) in allowed:
                    result.setdefault(file['original'], {})['files'] = value['files']
    for value in list(result.values()):
        if value.get('url'):
            original = value['url'].split('/', 5)[-1]
            result.setdefault(original, value)
    return result


def archived_fallbacks(records: dict | None = None, blacklist=(), exclusions=()) -> dict:
    """Recover the preserved artifact, never republish its unavailable original."""
    result = defaultdict(list)
    records = load_records() if records is None else records
    raw_oids = load_raw_oids()
    release_rows = eligible_ledger(include_unavailable_reviewed=True)
    manifests = load_source_manifests()
    records, _ = reassociate_verified_sources(
        records, pinned_release_targets(release_rows, manifests, raw_oids))
    rows = [(row, best_publishable_snapshot(row, raw_oids)) for row in records.values()]
    if not rows:
        return result
    eligible = defaultdict(dict)
    for row in release_rows:
        eligible[identity(row['url'])][row['cve']] = row
    selected = {}
    from archive_sources import source_rank
    bounds = release_bounds([pair for pairs in eligible.values() for pair in pairs.values()])
    scoped = scoped_source_exclusions()
    reviewed = reviewed_primary_sources()
    companions = reviewed_companion_sources()
    parent_failures = reviewed_parent_hash_failures(manifests)
    for row, snap in rows:
        parts = pinned_file_parts(row['original'])
        if parts and reviewed_hash_failed(manifests, *parts, parent_failures):
            continue
        excluded = revision_excluded_cves(row['original'], scoped)
        sources = list(row.get('parents', {})) or [row.get('parent') or row['original']]
        for source in sources:
            if link_health.repository(source) in blacklist:
                continue
            source_excluded = revision_excluded_cves(source, scoped)
            selection = (source_selection(row, source, manifests, raw_oids, reviewed, parent_failures)
                         if source != row['original'] else None)
            if selection == {}:
                continue
            source_snap = snap
            if selection and re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(selection.get('oid', ''))):
                source_snap = proven_snapshot(row, {'original': row['original'],
                                                    'expected_blobs': [selection['oid']], 'strict_blobs': True})
            if not source_snap:
                continue
            cves = selection.get('cves', row.get('cves', [])) if selection else row.get('cves', [])
            for cve, pair in eligible.get(identity(source), {}).items():
                if (cve, identity(row['original'])) in companions:
                    continue
                if not parent_repository_matches(records, source, pair.get('repo')):
                    continue
                if cve in excluded or cve in source_excluded or (source != row['original'] and cve not in cves):
                    continue
                if source_snap['timestamp'] < bounds[identity(source)][cve]:
                    continue
                if (re.fullmatch(r'CVE-\d{4}-\d{4,}', cve)
                        and (cve, link_health.repository(source)) not in exclusions
                        and pair and (link_health.unavailable(source) or pair.get('gone_reason') == 'unavailable')):
                    field = pair.get('field', 'poc')
                    path = '/'.join(parse.unquote(parse.urlsplit(row['original']).path).strip('/').split('/')[3:])
                    rank = (source != row['original'], source_rank(path, [cve]), row['original'])
                    key = (cve, identity(source))
                    if key not in selected or rank < selected[key][0]:
                        selected[key] = (rank, field, source_snap['url'])
    for (cve, _), (_, field, url) in sorted(selected.items()):
        if (field, url) not in result[cve]:
            result[cve].append((field, url))
    return result


class ArchiveError(Exception):
    def __init__(self, reason: str, *, cooldown: int = 0, fatal: bool = False):
        super().__init__(reason)
        self.cooldown = cooldown
        self.fatal = fatal


def capture_api_unavailable(problem: ArchiveError) -> bool:
    return not problem.fatal and (str(problem) in {
        'service-transport-failures', 'invalid-response', 'invalid-capacity-response',
        'error:celery', 'error:internal-server-error', 'error:no-browsers-available',
    } or bool(re.fullmatch(r'http-5\d\d', str(problem))))


def service_outage(problem: ArchiveError) -> bool:
    return capture_api_unavailable(problem) or str(problem) in {
        'invalid-availability-response', 'invalid-snapshot-response',
    } or bool(re.fullmatch(r'replay-http-5\d\d', str(problem)))


def service_error(reason: str) -> ArchiveError | None:
    if reason in {'error:max-daily-bandwidth', 'error:max-daily-bandwidth-from-ip'}:
        return ArchiveError(reason, cooldown=86400)
    if reason == 'error:user-session-limit':
        return ArchiveError(reason, cooldown=300)
    if reason == 'error:blocked-client-ip':
        return ArchiveError(reason, cooldown=3600)
    if reason in {'error:celery', 'error:job-failed', 'error:internal-server-error',
                  'error:no-browsers-available', 'error:proxy-error', 'error:capture-location-error', 'error:cannot-fetch'}:
        return ArchiveError(reason, cooldown=600)
    return None


class NoRedirect(request.HTTPRedirectHandler):
    # IA credentials are never forwarded to a redirected origin.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def response_bytes(response, limit: int) -> bytes:
    encoding = response.headers.get('Content-Encoding', '').lower()
    if encoding in {'', 'identity'}:
        body = response.read(limit + 1)
    elif encoding == 'gzip':
        try:
            with gzip.GzipFile(fileobj=response) as stream:
                body = stream.read(limit + 1)
        except (gzip.BadGzipFile, EOFError, zlib.error):
            raise ArchiveError('invalid-compressed-response') from None
    else:
        raise ArchiveError('unsupported-response-encoding')
    if len(body) > limit:
        raise ArchiveError('response-too-large')
    return body


def reviewed_response_hashes(response, size: int, expected: str) -> tuple[int, str, str]:
    """Hash one reviewed large response without retaining or duplicating it."""
    if not source_artifacts.valid_revision(expected):
        raise ArchiveError('invalid-reviewed-blob')
    encoding = response.headers.get('Content-Encoding', '').lower()
    if encoding in {'', 'identity'}:
        stream = response
    elif encoding == 'gzip':
        stream = gzip.GzipFile(fileobj=response)
    else:
        raise ArchiveError('unsupported-response-encoding')
    git_digest = (hashlib.sha1 if len(expected) == 40 else hashlib.sha256)(f'blob {size}\0'.encode())
    reviewed_digest = hashlib.sha256()
    total = 0
    try:
        while chunk := stream.read(HASH_CHUNK_BYTES):
            total += len(chunk)
            if total > size:
                raise ArchiveError('response-too-large')
            git_digest.update(chunk)
            reviewed_digest.update(chunk)
    except (gzip.BadGzipFile, EOFError, zlib.error):
        raise ArchiveError('invalid-compressed-response') from None
    finally:
        if stream is not response:
            stream.close()
    return total, git_digest.hexdigest(), reviewed_digest.hexdigest()


class ReplayRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        destination = parse.urlsplit(newurl)
        if destination.scheme != 'https' or destination.netloc != 'web.archive.org':
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def after(seconds: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime('%Y-%m-%dT%H:%M:%SZ')


def retry_delay(value: str, default: int = 300) -> int:
    try:
        seconds = int(value) if value.isdigit() else (parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()
        return max(default, int(seconds))
    except (ValueError, TypeError, OverflowError):
        return default


class Client:
    def __init__(self, access: str = '', secret: str = '', interval: float = CAPTURE_INTERVAL):
        self.auth = f'LOW {access}:{secret}' if access and secret else ''
        self.interval = max(CAPTURE_INTERVAL if self.auth else 21, interval)
        self.last_submit = 0.0
        self.last_request = 0.0
        self.request_lock = threading.Lock()
        self.lookup_retry_after = ''
        self.replay_retry_after = ''
        self.local = threading.local()
        self.failures = {}
        self.successes = Counter()

    @property
    def operation(self):
        return getattr(self.local, 'operation', 'request')

    @operation.setter
    def operation(self, value):
        self.local.operation = value

    def failure(self, key: str, problem: ArchiveError) -> ArchiveError:
        message = str(problem)
        if message.startswith('transport-') or message.startswith('replay-') and not message.startswith('replay-http-'):
            with self.request_lock:
                failures = (self.failures.get(self.operation, []) + [key])[-5:]
                self.failures[self.operation] = failures
                if len(failures) >= 5 and len(set(failures)) >= 3:
                    return ArchiveError('service-transport-failures', cooldown=900)
        else:
            self.responded()
        return problem

    def responded(self):
        with self.request_lock:
            self.failures.pop(self.operation, None)

    def succeeded(self):
        with self.request_lock:
            self.successes[self.operation] += 1

    def json(self, url: str, data: dict | None = None, *, auth: bool = False) -> dict:
        self.operation = ('capture' if data is not None else 'availability' if url.startswith(AVAILABILITY)
                          else 'account' if '/status/user' in url else 'capture-status')
        # Space lookups and status requests too, not just capture submissions.
        with self.request_lock:
            time.sleep(max(0, 1 - (time.monotonic() - self.last_request)))
            if self.operation == 'availability' and self.lookup_retry_after > now():
                delay = (datetime.fromisoformat(self.lookup_retry_after.replace('Z', '+00:00'))
                         - datetime.now(timezone.utc)).total_seconds()
                raise ArchiveError('lookup-cooldown', cooldown=max(1, int(delay) + 1))
            self.last_request = time.monotonic()
        headers = {'Accept': 'application/json', 'User-Agent': AGENT, 'Accept-Encoding': 'identity'}
        if auth and self.auth:
            if parse.urlsplit(url).netloc != 'web.archive.org':
                raise ValueError('Credentials may only be sent to Wayback')
            headers['Authorization'] = self.auth
        payload = None if data is None else parse.urlencode(data).encode()
        req = request.Request(url, data=payload, headers=headers)
        try:
            # Busy-host captures can be queued before SPN returns a job ID.
            # Allow that delay without issuing duplicate submission requests.
            with request.build_opener(NoRedirect).open(req, timeout=90 if data is not None else 20) as response:
                self.responded()
                value = json.loads(response_bytes(response, 1_000_000))
            if not isinstance(value, dict):
                raise ArchiveError('invalid-response', cooldown=600)
            self.succeeded()
            return value
        except error.HTTPError as exc:
            code = exc.code
            retry = exc.headers.get('Retry-After', '')
            exc.close()
            delay = retry_delay(retry) if code == 429 else retry_delay(retry, 600) if code >= 500 else 0
            if self.operation == 'availability' and delay:
                self.lookup_retry_after = max(self.lookup_retry_after, after(delay))
            self.responded()
            if code in {401, 403} and parse.urlsplit(url).path != '/save/status/user' and auth:
                # SPN can return the target's access failure at this endpoint.
                # Confirm account access before declaring credentials invalid.
                operation = self.operation
                self.account()
                self.operation = operation
                raise ArchiveError(f'target-http-{code}') from None
            raise ArchiveError(f'http-{code}', cooldown=delay or (900 if code in {401, 403} and not auth else 0),
                               fatal=auth and code in {401, 403}) from None
        except (ValueError, EOFError):
            raise ArchiveError('invalid-response', cooldown=600) from None
        except (OSError, error.URLError, HTTPException) as exc:
            cause = getattr(exc, 'reason', exc)
            raise ArchiveError('transport-' + type(cause).__name__) from None

    def lookup(self, url: str, timestamp: str = '') -> dict | None:
        query = {'url': parse.urldefrag(url).url}
        if timestamp:
            query['timestamp'] = re.sub(r'\D', '', timestamp)[:14]
        result = self.json(AVAILABILITY + '?' + parse.urlencode(query))
        if not isinstance(result.get('archived_snapshots'), dict):
            raise ArchiveError('invalid-availability-response', cooldown=600)
        row = result['archived_snapshots'].get('closest') or {}
        if not row:
            return None
        if row.get('available') is not True or str(row.get('status')) != '200':
            return None
        replay = str(row.get('url', '')).replace('http://web.archive.org/', 'https://web.archive.org/', 1)
        candidate = {'url': replay, 'timestamp': row.get('timestamp'), 'verified_at': now()}
        if not valid_snapshot({'snapshot': candidate}):
            raise ArchiveError('invalid-snapshot-response', cooldown=600)
        captured = replay.split('/web/' + candidate['timestamp'] + '/', 1)[1]
        if not equivalent(captured, url):
            return None
        return candidate

    def submit(self, url: str, *, retry: bool = False) -> dict:
        time.sleep(max(0, self.interval - (time.monotonic() - self.last_submit)))
        self.last_submit = time.monotonic()
        pinned = pinned_file(url)
        payload = {'url': parse.urldefrag(url).url, 'capture_all': '0', 'capture_outlinks': '0',
                   'skip_first_archive': '1', 'if_not_archived_within': '1s' if retry else '36500d' if pinned else '30d'}
        if pinned:
            payload.update(force_get='1', js_behavior_timeout='0')
        return self.json(API, payload, auth=True)

    def status(self, job: str) -> dict:
        if not re.fullmatch(r'[a-zA-Z0-9-]+', job):
            raise ArchiveError('invalid-job-id')
        return self.json(API + '/status/' + job, auth=True)

    def account(self) -> dict:
        row = self.json(API + '/status/user?' + parse.urlencode({'_t': int(time.time() * 1000)}), auth=True)
        if not isinstance(row.get('available'), int):
            raise ArchiveError('invalid-capacity-response', cooldown=300)
        return row

    def capacity(self) -> int:
        row = self.account()
        for field in ('daily_captures', 'daily_status'):
            used, limit = row.get(field), row.get(field + '_limit')
            if isinstance(used, int) and isinstance(limit, int) and used >= limit:
                raise ArchiveError('daily-quota-exhausted', cooldown=86400)
        available = row.get('available')
        if not isinstance(available, int) or available < 0:
            raise ArchiveError('invalid-capacity-response', cooldown=300)
        return min(3, available)


def verify_snapshot(snap: dict, original: str, expected_blobs=(), repo_id=None, *, strict_blobs=False, client=None) -> bool:
    """Replay must load content, not a login page or an archive error wrapper."""
    replay = snap['url'].replace('/' + snap['timestamp'] + '/', '/' + snap['timestamp'] + 'id_/', 1)
    raw = parse.urlsplit(original).hostname == 'raw.githubusercontent.com'
    expected = exact_blob({'expected_blobs': expected_blobs, 'strict_blobs': strict_blobs})
    reviewed = reviewed_replay_identity(original, expected) if raw and expected else None
    limit = reviewed['bytes'] if reviewed and reviewed['bytes'] > DEFAULT_REPLAY_BYTES else DEFAULT_REPLAY_BYTES
    global LAST_REPLAY
    with REPLAY_LOCK:
        time.sleep(max(0, PENDING_INTERVAL - (time.monotonic() - LAST_REPLAY)))
        if client is not None and isinstance(client.replay_retry_after, str) and client.replay_retry_after > now():
            raise ArchiveError('replay-cooldown')
        LAST_REPLAY = time.monotonic()
    try:
        with request.build_opener(ReplayRedirect).open(request.Request(replay, headers={'User-Agent': AGENT}), timeout=30) as response:
            final = parse.urlsplit(response.url)
            if (response.status != 200 or final.hostname != 'web.archive.org'
                    or not final.path.startswith('/web/' + snap['timestamp'] + 'id_/')):
                return False
            final_original = (final.path + ('?' + final.query if final.query else '')).split(
                '/web/' + snap['timestamp'] + 'id_/', 1)[1]
            if not equivalent(final_original, original):
                return False
            streamed = reviewed_response_hashes(response, reviewed['bytes'], expected) if raw and reviewed else None
            body = None if streamed else response_bytes(response, limit)
            mime = response.headers.get('Content-Type', '').lower()
        if streamed:
            length, digest, reviewed_digest = streamed
            if (length != reviewed['bytes'] or digest != expected
                    or reviewed_digest != reviewed['sha256']):
                return False
            verified_raw = True
            verified_blob = digest
        elif not body:
            return False
        else:
            verified_raw = False
            verified_blob = None
        if raw and not expected:
            return False
        if raw and not streamed:
            digest = source_artifacts.git_blob_oid(body, expected)
            if digest != expected:
                return False
            verified_raw = True
            verified_blob = digest
        if not verified_raw and body.strip() in {b'404: Not Found', b'Not Found', b'Access Denied'}:
            return False
        if not verified_raw and ('html' in mime or body.lstrip().lower().startswith(b'<!doctype html')):
            text = body.decode('utf-8', errors='replace')
            if repo_id and parse.urlsplit(original).hostname in {'github.com', 'www.github.com'}:
                found = re.search(r'<meta\s+name="octolytics-dimension-repository_id"\s+content="(\d+)"', text)
                if not found or found[1] != str(repo_id):
                    return False
            title = re.search(r'<title[^>]*>(.*?)</title>', text, re.I | re.S)
            if title and re.search(r'^\s*(404\b|(?:page )?not found\b|page unavailable\b|access denied\b|sign in\b|log in\b|just a moment\b|Wayback Machine\s*$)', title[1], re.I):
                return False
            if parse.urlsplit(original).hostname in {'hackerone.com', 'www.hackerone.com'}:
                # A 200 HackerOne application shell is not a saved public report.
                if not re.search(r'"vulnerability_information"\s*:\s*"[^"\s]|report-content[^>]*>\s*\S', text):
                    return False
        if parse.urlsplit(original).path.endswith('.json') and 'hackerone.com' == parse.urlsplit(original).hostname:
            report = json.loads(body)
            if not isinstance(report, dict) or not report.get('disclosed_at') or not report.get('vulnerability_information'):
                return False
        snap['verified_at'] = now()
        if verified_blob:
            snap['blob'] = verified_blob
        return True
    except ArchiveError as exc:
        if str(exc) in {'response-too-large', 'unsupported-response-encoding', 'invalid-compressed-response'}:
            return False
        raise
    except error.HTTPError as exc:
        status = exc.code
        retry = exc.headers.get('Retry-After', '')
        exc.close()
        if status in {404, 429} or status >= 500:
            delay = (retry_delay(retry) if status == 429
                     else retry_delay(retry, 600) if status >= 500 else 0)
            raise ArchiveError(f'replay-http-{status}', cooldown=delay) from None
        return False
    except (OSError, error.URLError, HTTPException, EOFError) as exc:
        cause = getattr(exc, 'reason', exc)
        if not isinstance(cause, BaseException):
            cause = exc
        raise ArchiveError('replay-' + type(cause).__name__) from None
    except ValueError:
        return False


def reviewed_primary_sources() -> dict[tuple[str, str], str]:
    from source_artifacts import ArtifactEvidence, load_reviews

    result = {}
    for review in load_reviews():
        if review.get('companion_only'):
            continue
        artifact = ArtifactEvidence(review['cve'], review['repository'], review['path'],
                                    review['revision'], review['sha256'], review['id'])
        raw = (f'https://raw.githubusercontent.com/{review["repository"]}/{review["revision"]}/'
               f'{parse.quote(review["path"], safe="/")}')
        result[(review['cve'], identity(artifact.url))] = identity(raw)
    return result


def reviewed_companion_sources() -> set[tuple[str, str]]:
    from source_artifacts import ArtifactEvidence, load_reviews

    result = set()
    for review in load_reviews():
        if not review.get('companion_only'):
            continue
        artifact = ArtifactEvidence(review['cve'], review['repository'], review['path'],
                                    review['revision'], review['sha256'], review['id'])
        raw = (f'https://raw.githubusercontent.com/{review["repository"]}/{review["revision"]}/'
               f'{parse.quote(review["path"], safe="/")}')
        result.update(((review['cve'], identity(artifact.url)), (review['cve'], identity(raw))))
    return result


def eligible_ledger(min_year: int = 2026, *, include_unavailable_reviewed: bool = False) -> list[dict]:
    import releases
    from build_site import load_blacklist, load_source_exclusions, load_reference_exclusions, link_key, METADATA_INPUT
    blacklist, exclusions, references = load_blacklist(), load_source_exclusions(), load_reference_exclusions()
    reviewed = reviewed_primary_sources()
    reviewed_cves = {cve for cve, _ in reviewed}
    scoped = scoped_source_exclusions()
    rejected = set()
    for path in METADATA_INPUT.glob('*.json'):
        if path.stem.isdigit():
            rejected.update(cve for cve, meta in json.loads(path.read_text()).items() if meta.get('rejected'))
    result = []
    for row in releases.load_ledger().values():
        url = row['url']
        cve = re.fullmatch(r'CVE-(\d{4})-\d{4,}', row.get('cve', ''))
        recent_release = (moment := releases.timestamp(canonical_release_date(row))) is not None and moment.year >= min_year
        older = cve and int(cve[1]) < min_year and not recent_release
        reviewed_primary = (row['cve'], identity(url)) in reviewed if older and row['cve'] in reviewed_cves else False
        if (not cve or older
                and (not reviewed_primary or not include_unavailable_reviewed
                     and (row.get('gone') or link_health.unavailable(url)))
                or not public_url(url) or row['cve'] in rejected
                or parse.urlsplit(url).hostname == 'web.archive.org'
                or link_health.repository(url) in blacklist
                or (row['cve'], link_health.repository(url)) in exclusions
                or row['cve'] in revision_excluded_cves(url, scoped)
                or (row['cve'], link_key(url)) in references
                or row.get('gone') and row.get('gone_reason') != 'unavailable'):
            continue
        result.append(row)
    return result


def inventory(min_year: int = 2026) -> dict:
    import releases

    result = {}
    eligible = eligible_ledger(min_year)
    bounds = release_bounds(eligible, skew_minutes=0)
    manifests = load_source_manifests()
    raw_oids = load_raw_oids()
    scoped = scoped_source_exclusions()
    reviewed = reviewed_primary_sources()
    companions = reviewed_companion_sources()
    parent_failures = reviewed_parent_hash_failures(manifests)
    reviewed_only = {}
    for row in eligible:
        url = row['url']
        key = identity(url)
        review_raw = reviewed.get((row['cve'], key))
        if review_raw and int(row['cve'].split('-')[1]) < min_year:
            released = releases.timestamp(canonical_release_date(row))
            if not released or released.year < min_year:
                reviewed_only[(key, row['cve'])] = review_raw
        target = result.setdefault(key, {'original': url, 'cves': [], 'priority': ''})
        if row['cve'] not in target['cves']:
            target['cves'].append(row['cve'])
        target['priority'] = max(target['priority'], row.get('seen') or row.get('released') or '')
        if review_raw:
            target['reviewed_primary'] = True
        if row.get('repo'):
            target['repo_id'] = str(row['repo'])
        # Pin actual code bytes when source inspection already identified a revision.
        sha = row.get('sha') if row.get('commit_verified') else None
        repo = link_health.repository(url)
        files = set()
        if repo and re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', sha or ''):
            files.update((sha, path) for path in row.get('history_paths', []))
        pinned = re.fullmatch(r'/[^/]+/[^/]+/(?:blob|raw)/([0-9a-f]{40}(?:[0-9a-f]{24})?)/(.+)', parse.urlsplit(url).path)
        if repo and pinned:
            files.add((pinned[1], parse.unquote(pinned[2])))
        for revision, path in sorted(files):
            raw = f'https://raw.githubusercontent.com/{repo}/{revision}/{parse.quote(path, safe="/")}'
            raw_key = identity(raw)
            if reviewed_hash_failed(manifests, repo, revision, path, parent_failures):
                continue
            if (reviewed_only.get((key, row['cve']), raw_key) != raw_key
                    and (row['cve'], raw_key) not in companions):
                continue
            if row['cve'] in revision_excluded_cves(raw, scoped):
                continue
            item = result.setdefault(raw_key, {'original': raw, 'cves': [],
                                                     'priority': target['priority'], 'parent': key,
                                                     'parent_original': url})
            if review_raw == raw_key:
                item['reviewed_primary'] = True
            item.setdefault('parents', {})[key] = url
            history_blobs = row.get('history_blobs', {})
            if (revision == sha and isinstance(history_blobs, dict)
                    and re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(history_blobs.get(path, '')))):
                item.setdefault('_blob_candidates', set()).add(history_blobs[path])
            manifest_oid = raw_oids.get(raw_key)
            if re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(manifest_oid or '')):
                item.setdefault('_blob_candidates', set()).add(manifest_oid)
            if review_raw == raw_key:
                selection = source_selection({'original': raw, 'cves': [row['cve']]}, key,
                                             manifests, raw_oids, reviewed, parent_failures)
                if selection and re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(selection.get('oid', ''))):
                    item.setdefault('_blob_candidates', set()).add(selection['oid'])
            if row['cve'] not in item['cves']:
                item['cves'].append(row['cve'])
    from archive_sources import MIN_SCAN_VERSION, repository_source, source_rank
    for parent, manifest in manifests.items():
        if parent not in result or not repository_source(result[parent]['original']):
            continue
        if (manifest.get('scan_version') or 0) < MIN_SCAN_VERSION and manifest.get('candidate_files', 0) > 100:
            continue
        target = result[parent]
        repo, revision = manifest.get('repository', ''), manifest.get('revision', '')
        if repo != link_health.repository(target['original']) or not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', revision):
            continue
        files = sorted(manifest.get('files', []), key=lambda entry: source_rank(entry.get('path', ''), target['cves']))
        for rank, entry in enumerate(files):
            path, oid = entry.get('path', ''), entry.get('oid', '')
            revision = entry.get('revision') or manifest.get('revision', '')
            if (not path or any(p in {'', '.', '..'} for p in path.split('/'))
                    or not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', oid) or not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', revision)):
                continue
            raw = f'https://raw.githubusercontent.com/{repo}/{revision}/{parse.quote(path, safe="/")}'
            if reviewed_hash_failed(manifests, repo, revision, path, parent_failures):
                continue
            cves = sorted(set(entry.get('cves', target['cves'])) & set(target['cves']))
            raw_key = identity(raw)
            cves = [cve for cve in cves if (reviewed_only.get((parent, cve), raw_key) == raw_key
                                            or (cve, raw_key) in companions)]
            cves = [cve for cve in cves if cve not in revision_excluded_cves(raw, scoped)]
            if not cves:
                continue
            item = {'original': raw, 'cves': cves, 'priority': target['priority'],
                                     'parent': parent, 'parent_original': target['original'], 'rank': rank}
            previous = result.get(raw_key, {})
            if previous.get('reviewed_primary'):
                item['reviewed_primary'] = True
            candidates = set(previous.get('_blob_candidates', ()))
            candidates.add(oid)
            parents = dict(previous.get('parents', {}))
            if previous.get('parent'):
                parents[previous['parent']] = previous.get('parent_original', previous['parent'])
            parents[parent] = target['original']
            item.update(cves=sorted(set(cves) | set(previous.get('cves', []))), parents=parents,
                        _blob_candidates=candidates)
            result[raw_key] = item
    for key, target in result.items():
        candidates = target.pop('_blob_candidates', set())
        authoritative = raw_oids.get(key) if pinned_file(key) else None
        if pinned_file(key) and key in raw_oids and authoritative is None:
            candidates = set()
        elif re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', str(authoritative or '')):
            candidates = {authoritative}
        if len(candidates) == 1:
            target.update(expected_blobs=list(candidates), strict_blobs=True)
        else:
            target.pop('expected_blobs', None)
            target.pop('strict_blobs', None)
        set_capture_bounds(key, target, bounds)
    return result


def equivalent(left: str, right: str, *, legacy_slash: bool = False) -> bool:
    def parts(url):
        parsed = parse.urlsplit(identity(url))
        path = parsed.path
        if (legacy_slash or parsed.hostname == 'github.com'
                and re.fullmatch(r'/[^/]+/[^/]+/?', path)):
            path = path.rstrip('/')
        return parsed.netloc.lower().removeprefix('www.'), path, parsed.query
    return public_url(left) and public_url(right) and parts(left) == parts(right)


def active_job(row: dict) -> bool:
    return bool(row.get('job_id') and row.get('submitted_at', '') > after(-3600))


def verify_candidate(row: dict, client: Client | None = None) -> None:
    if client is not None:
        client.operation = 'replay'
        if isinstance(client.replay_retry_after, str) and client.replay_retry_after > now():
            row.update(status='pending', next_check_at=client.replay_retry_after)
            return
    snap = row['candidate']
    if snap['timestamp'] == row.get('expired_capture'):
        row.pop('candidate', None)
        row.pop('candidate_seen_at', None)
        row.pop('verify_attempts', None)
        row.pop('missing_replays', None)
        row.update(error='capture-replay-missing', next_check_at=after(30 * 86400 if row.get('unavailable_since') else 3600))
        if not row.get('unavailable_since'):
            row['bad_capture'] = True
        return
    first_seen = row.setdefault('candidate_seen_at', now())
    captured = snap['url'].split('/web/' + snap['timestamp'] + '/', 1)[1]
    moment = datetime.strptime(snap['timestamp'], '%Y%m%d%H%M%S').replace(tzinfo=timezone.utc)
    lower = datetime.fromisoformat(row['not_before'].replace('Z', '+00:00')) if row.get('not_before') else None
    upper = datetime.fromisoformat(row['unavailable_since'].replace('Z', '+00:00')) if row.get('unavailable_since') else None
    row['next_check_at'] = after(60)
    row['verify_attempts'] = row.get('verify_attempts', 0) + 1
    row['next_check_at'] = after(min(3600, 60 * 2 ** min(row['verify_attempts'] - 1, 6)))
    valid = equivalent(captured, row['original']) and (lower is None or moment >= lower - timedelta(minutes=5))
    valid = valid and (upper is None or moment <= upper)
    try:
        valid = valid and verify_snapshot(snap, row['original'], row.get('expected_blobs', ()), row.get('repo_id'),
                                          strict_blobs=bool(row.get('strict_blobs')), client=client)
    except ArchiveError as exc:
        if str(exc) == 'replay-cooldown' and client is not None:
            row.update(status='pending', next_check_at=client.replay_retry_after)
            row['verify_attempts'] -= 1
            return
        if str(exc) == 'replay-http-404':
            row['missing_replays'] = row.get('missing_replays', 0) + 1
        if str(exc) == 'replay-http-404' and row['missing_replays'] >= 3 and first_seen <= after(-48 * 3600):
            row.pop('candidate', None)
            row.pop('candidate_seen_at', None)
            row.pop('verify_attempts', None)
            row.pop('missing_replays', None)
            row.update(expired_capture=snap['timestamp'], lookup_required=True, next_check_at=after(3600))
        raise
    row.pop('missing_replays', None)
    if client is not None:
        client.responded()
        client.succeeded()
    if valid:
        snap['verified_at'] = now()
        if not valid_snapshot({'original': row['original'], 'snapshot': snap}):
            row.pop('candidate', None)
            row.update(error='invalid-capture-response', next_check_at=after(86400))
            return
        current_bound = row.get('recapture_after') or row.get('not_before')
        candidate_current = (not current_bound or moment >=
                             datetime.fromisoformat(current_bound.replace('Z', '+00:00')) - timedelta(minutes=5))
        repository_replaced = bool(row.get('repository_replaced'))
        if repository_replaced:
            row.pop('snapshot', None)
            row.pop('latest_snapshot', None)
        # Retain the earliest verified capture and the newest later one.
        merge_verified_snapshots(row, {'snapshot': snap})
        if repository_replaced and candidate_current:
            row.pop('repository_replaced', None)
        if row.get('rejected_replay', {}).get('url') == snap['url']:
            row.pop('rejected_replay', None)
        if capture_current(row, row):
            row.update(status='available', attempts=0, next_check_at=after(30 * 86400))
            row.pop('error', None)
        else:
            row.update(status='retry', error='capture-before-latest-release', next_check_at=after(6 * 3600))
        row.pop('bad_capture', None)
        row.pop('lookup_required', None)
        row.pop('expired_capture', None)
        row.pop('empty_lookups', None)
    else:
        row.update(error='capture-content-unverified', bad_capture=True,
                   next_check_at=after(min(7 * 86400, 3600 * 2 ** min(row.get('attempts', 0), 8))))
        if pinned_file(row['original']) and exact_blob(row):
            row['rejected_replay'] = {'url': snap['url'], 'oid': exact_blob(row)}
        if row.get('unavailable_since'):
            defer_dead_lookup(row)
    row.pop('candidate', None)
    row.pop('candidate_seen_at', None)
    row.pop('verify_attempts', None)


def defer_dead_lookup(row: dict) -> None:
    count = row.get('empty_lookups', 0) + 1
    delays = (3600, 6 * 3600, 86400, 3 * 86400, 30 * 86400)
    row.update(empty_lookups=count, next_check_at=after(delays[min(count - 1, len(delays) - 1)]))


def capture_failure(row: dict, reason: str) -> None:
    row['error'] = reason
    if problem := service_error(reason):
        raise problem
    if reason == 'error:too-many-daily-captures':
        row['next_check_at'] = after(86400)
    if reason in {'error:too-many-requests', 'error:max-daily-bandwidth-host', 'error:too-many-daily-captures-host'}:
        row['host_retry_after'] = after(60 if reason == 'error:too-many-requests' else 86400)


def process(key: str, target: dict, rows: dict, client: Client, *, capture: bool,
            directory: Path | None = None, allow_submit: bool = True) -> None:
    row = rows.setdefault(key, {**target, 'attempts': 0})
    previous_blob = exact_blob(row)
    previous_repo = row.get('repo_id')
    repository_replaced = bool(best_snapshot(row) and previous_repo and target.get('repo_id')
                               and str(previous_repo) != str(target['repo_id']))
    for field in ('not_before', 'recapture_after', 'repo_id', 'parent', 'parent_original', 'parents', 'expected_blobs', 'strict_blobs'):
        row.pop(field, None)
    row.update(target)  # Drop corrected CVE associations; don't union stale ones.
    if repository_replaced:
        row['repository_replaced'] = str(previous_repo)
    row.update(checked_at=now(), status='retry')
    captured = best_snapshot(row)
    current_blob = exact_blob(row)
    if (pinned_file(row['original']) and captured and current_blob and previous_blob != current_blob
            and captured.get('blob') != current_blob):
        row['proof_required'] = current_blob
    if pinned_file(row['original']) and not exact_blob(row):
        row.update(status='awaiting-source-oid', next_check_at=after(7 * 86400))
        return
    unavailable = link_health.unavailable(row['original'])
    if unavailable:
        row.setdefault('unavailable_since', link_health.unavailable_since(row['original']) or now())
        if capture_current(row, target):
            row.pop('job_id', None)
            row.pop('candidate', None)
            row.pop('lookup_required', None)
            row.update(status='available', next_check_at=after(30 * 86400))
            return
    else:
        row.pop('unavailable_since', None)
        row.pop('empty_lookups', None)
    if row.get('candidate'):
        verify_candidate(row, client)
        return
    captured = best_snapshot(row)
    if pinned_file(row['original']) and (captured := replayable_snapshot(row, row)):
        lower = row.get('recapture_after') or row.get('not_before')
        moment = datetime.strptime(captured['timestamp'], '%Y%m%d%H%M%S').replace(tzinfo=timezone.utc)
        if not lower or moment >= datetime.fromisoformat(lower.replace('Z', '+00:00')) - timedelta(minutes=5):
            row['candidate'] = copy.deepcopy(captured)
            row['candidate_seen_at'] = now()
            verify_candidate(row, client)
            return
    recover_job = bool(row.get('lookup_required'))
    if row.get('job_id'):
        row['next_check_at'] = after(30)
        try:
            status = client.status(row['job_id']) if active_job(row) else {}
        except ArchiveError as exc:
            if str(exc) not in {'http-404', 'http-410'}:
                raise
            status = {}
        if status.get('status') == 'pending':
            delay = 60 if row.get('submitted_at', '') <= after(-300) else 10
            row.update(status='pending', next_check_at=after(delay))
            return
        row.pop('job_id', None)
        if status.get('status') == 'success':
            try:
                row['candidate'] = {'url': snapshot_url(status.get('original_url', row['original']), status['timestamp']),
                                    'timestamp': status['timestamp']}
                row['candidate_seen_at'] = now()
            except (ValueError, TypeError, KeyError):
                row.update(error='invalid-capture-response', next_check_at=after(3600))
                return
            verify_candidate(row, client)
            return  # Never resubmit a terminal job in the same run.
        if status.get('status') == 'error':
            row['next_check_at'] = after(3600)
            capture_failure(row, str(status.get('status_ext') or 'capture-error'))
            return
        recover_job = True
    if recover_job:
        row['lookup_required'] = True
    row['next_check_at'] = after(3600)
    needs_lookup = (not capture or unavailable or recover_job or
                    not row.get('parent') and not valid_snapshot(row) and row.get('lookup_checked_at', '') < after(-30 * 86400))
    lookup_blocked = isinstance(client.lookup_retry_after, str) and client.lookup_retry_after > now()
    if needs_lookup and lookup_blocked and (not capture or unavailable or recover_job):
        row.update(error='lookup-cooldown', next_check_at=client.lookup_retry_after)
        return
    if needs_lookup and not lookup_blocked:
        snap = client.lookup(row['original'], row['unavailable_since']) if row.get('unavailable_since') else client.lookup(row['original'])
        row['lookup_checked_at'] = now()
        row.pop('lookup_required', None)
        if snap:
            row['candidate'] = snap
            row['candidate_seen_at'] = now()
            verify_candidate(row, client)
            return
        if unavailable:
            defer_dead_lookup(row)
    if not capture or unavailable:
        row['status'] = 'not-found'
        if not unavailable:
            row['next_check_at'] = ''  # A negative lookup is ready for capture now.
        return
    if not allow_submit:
        row.update(status='queued', next_check_at='')
        return
    day = now()[:10]
    budget = row.setdefault('submissions', {'date': day, 'count': 0})
    if budget['date'] != day:
        budget.update(date=day, count=0)
    if budget['count'] >= 2:
        row['next_check_at'] = after(86400)
        return
    row['attempts'] = row.get('attempts', 0) + 1
    row['next_check_at'] = after(min(7 * 86400, 3600 * 2 ** min(row['attempts'], 8)))
    budget['count'] += 1
    row['submitted_at'] = now()
    row['lookup_required'] = True
    if directory is not None:
        save_records(rows, {key}, directory)
    try:
        response = client.submit(row['original'], retry=bool(row.get('bad_capture'))
                                 or bool(best_snapshot(row) and not capture_current(row, target)))
    except ArchiveError as exc:
        if str(exc).startswith(('http-4', 'target-http-')):
            row.pop('lookup_required', None)
        if str(exc).startswith('transport-'):
            row['attempts'] -= 1
            row['next_check_at'] = after(3600)
            if str(exc) == 'transport-ConnectionRefusedError':
                budget['count'] -= 1
                row.pop('lookup_required', None)
        raise
    finally:
        # submit() may first wait for its pacing slot. Persist the completion
        # time so a restarted worker cannot underestimate the last request.
        row['submitted_at'] = now()
    row.pop('lookup_required', None)
    job = response.get('job_id')
    if job and re.fullmatch(r'[a-zA-Z0-9-]+', str(job)):
        row.update(job_id=job, status='pending', next_check_at=after(10))
        row.pop('error', None)
    else:
        capture_failure(row, str(response.get('status_ext') or 'capture-not-accepted')[:160])


def credentials() -> tuple[str, str]:
    access, secret = os.environ.get('IA_ACCESS_KEY', ''), os.environ.get('IA_SECRET_KEY', '')
    if bool(access) != bool(secret):
        raise ValueError('Both Internet Archive credentials must be set')
    if not access and not os.environ.get('GITHUB_ACTIONS'):
        path = Path.home() / '.config' / 'pocindex' / 'internet-archive.json'
        if path.exists():
            if path.stat().st_mode & 0o077:
                raise ValueError('Internet Archive credential file must be private (chmod 600)')
            stored = json.loads(path.read_text())
            access, secret = stored['access'], stored['secret']
    return access, secret


def capture_current(row: dict, target: dict) -> bool:
    if (row.get('repository_replaced') or row.get('repo_id') and target.get('repo_id')
            and str(row['repo_id']) != str(target['repo_id'])):
        return False
    snap = proven_snapshot(row, target)
    lower = target.get('recapture_after') or target.get('not_before')
    if not snap or not lower:
        return bool(snap)
    moment = datetime.strptime(snap['timestamp'], '%Y%m%d%H%M%S').replace(tzinfo=timezone.utc)
    return moment >= datetime.fromisoformat(lower.replace('Z', '+00:00')) - timedelta(minutes=5)


def select_targets(targets: dict, rows: dict, *, capture=False) -> list[str]:
    current_cache = {}
    stale_cache = {}

    def current(key: str) -> bool:
        if key not in current_cache:
            current_cache[key] = capture_current(rows.get(key, {}), targets[key])
        return current_cache[key]

    def stale(key: str) -> bool:
        if key not in stale_cache:
            stale_cache[key] = bool(best_snapshot(rows.get(key, {}))) and not current(key)
        return stale_cache[key]

    eligible = [key for key in targets if (not pinned_file(targets[key]['original']) or exact_blob(targets[key]))
                and not rows.get(key, {}).get('job_id')
                and not rows.get(key, {}).get('candidate')
                and not rows.get(key, {}).get('lookup_required')
                and (rows.get(key, {}).get('next_check_at', '') <= now()
                     or (pinned_file(targets[key]['original'])
                         and replayable_snapshot(rows.get(key, {}), targets[key]))
                     or bool(best_snapshot(rows.get(key, {}))) and not current(key)
                         and (rows.get(key, {}).get('repository_replaced')
                              or rows.get(key, {}).get('repo_id') and targets[key].get('repo_id')
                              and str(rows[key]['repo_id']) != str(targets[key]['repo_id']))
                     or ((targets[key].get('recapture_after') or targets[key].get('not_before', '')) >
                         (rows.get(key, {}).get('recapture_after') or rows.get(key, {}).get('not_before', ''))
                         and best_snapshot(rows.get(key, {})) and not current(key)))]
    pages = [key for key in eligible if not targets[key].get('parent')]
    checked = 'submitted_at' if capture else 'checked_at'
    fresh = sorted(pages, key=lambda k: (current(k),
                   bool(rows.get(k, {}).get(checked) or capture and rows.get(k, {}).get('empty_lookups')), targets[k]['priority'], k))
    recent = sorted(pages, key=lambda k: (stale(k), not current(k),
                    not bool(rows.get(k, {}).get(checked) or capture and rows.get(k, {}).get('empty_lookups')), targets[k]['priority'], k), reverse=True)
    files = sorted((k for k in eligible if targets[k].get('parent')
                    and not (capture and pinned_file(targets[k]['original']) and current(k))),
                   key=lambda k: (not stale(k), current(k), rows.get(k, {}).get('status') != 'queued',
                                  bool(rows.get(k, {}).get('submitted_at')),
                                  rows.get(k, {}).get('checked_at', ''), targets[k].get('rank', 0), k))
    from itertools import zip_longest
    def prioritize_reviewed(keys):
        reviewed = iter(sorted((key for key in keys if targets[key].get('reviewed_primary')),
                               key=lambda key: (targets[key]['priority'], key), reverse=True))
        regular = iter(key for key in keys if not targets[key].get('reviewed_primary'))
        return [key for group in zip_longest(reviewed, regular, regular, regular)
                for key in group if key is not None]

    def balance_parents(keys):
        grouped = defaultdict(list)
        for key in keys:
            grouped[targets[key]['parent']].append(key)
        parents = list(grouped)
        recent_parents = sorted(parents, key=lambda parent: max(targets[k]['priority'] for k in grouped[parent]), reverse=True)
        parents = list(dict.fromkeys(p for pair in zip_longest(recent_parents, parents) for p in pair if p is not None))
        # Give each nearby pair of repositories up to four files before moving
        # through the backlog, alternating between the two first. A single file
        # per repository can strand the rest of a fresh PoC thousands of slots back.
        result = []
        for offset in range(0, max((len(group) for group in grouped.values()), default=0), 4):
            for start in range(0, len(parents), 2):
                pair = parents[start:start + 2]
                for round_ in zip_longest(*(grouped[parent][offset:offset + 4] for parent in pair)):
                    result.extend(key for key in round_ if key is not None)
        return result
    stale_files = balance_parents([key for key in files if stale(key)])
    fresh_files = balance_parents([key for key in files if not stale(key)])
    if capture:
        fresh_queue, stale_queue = iter(fresh_files), iter(stale_files)
        files = [key for group in zip_longest(fresh_queue, fresh_queue, fresh_queue, stale_queue)
                 for key in group if key is not None]
    else:
        files = stale_files + fresh_files
    files = prioritize_reviewed(files)
    result, seen = [], set()
    # Alternate recent and old pages; reserve four slots per page for files.
    file_queue = iter(files)
    page_order = dict.fromkeys(key for group in zip_longest(recent, fresh) for key in group if key is not None)
    pages = iter(prioritize_reviewed(page_order))
    for group in zip_longest(pages, file_queue, file_queue, file_queue, file_queue):
        for key in group:
            if key is not None and key not in seen:
                result.append(key)
                seen.add(key)
    return result


def paused_until() -> str:
    """The end of the last pause that was set for the archive, or nothing."""
    pause = os.environ.get('POCINDEX_CAPTURE_PAUSED_UNTIL', '').strip()
    if not pause:
        return ''
    until = datetime.fromisoformat(pause.replace('Z', '+00:00'))
    if until.tzinfo is None:
        raise ValueError('missing timezone')
    return until.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def batch_result(targets: dict, rows: dict, outage: bool) -> int:
    """The exit code of a batch. An outage at web.archive.org is only a warning,
    because the next batch goes on from here. It is an error when targets have
    waited for three days, not counting a pause, without one getting a snapshot."""
    if outage:
        print('::warning::web.archive.org did not answer; the next run goes on from here', flush=True)
    newest = max((snap['verified_at'] for row in rows.values() for snap in verified_snapshots(row)), default='')
    if (newest and max(newest, paused_until()) < after(-3 * 86400)
            and any(not best_snapshot(rows.get(key, {})) for key in targets)):
        print(f'::error::Nothing has reached the Wayback Machine since {newest}', flush=True)
        return 1
    return 0


def lookup_pages(targets: dict, rows: dict, client: Client, directory: Path, limit: int, seconds: int) -> int:
    """Look up page captures with bounded concurrency and request pacing."""
    deadline = time.monotonic() + seconds
    completed, stopped, fatal = 0, False, False
    service_pauses = {}
    capture_paused = False
    control = directory / 'lookup-control.json'
    for name in ('control.json', 'replay-control.json'):
        replay_control = directory / name
        if replay_control.exists():
            saved = json.loads(replay_control.read_text())
            client.replay_retry_after = max(client.replay_retry_after, saved.get('retry_after', ''))
            if name == 'control.json':
                capture_paused = saved.get('capture_retry_after', '') > now()
    if control.exists():
        client.lookup_retry_after = json.loads(control.read_text()).get('retry_after', '')
    candidates = [k for k in targets if rows.get(k, {}).get('candidate')]
    due = sorted((k for k in candidates if rows[k].get('next_check_at', '') <= now()),
                 key=lambda k: (not targets[k].get('parent'), rows[k].get('next_check_at', ''), k))
    if isinstance(client.replay_retry_after, str) and client.replay_retry_after > now():
        due = []
    pages = {k: r for k, r in targets.items() if not r.get('parent')
             and ((not best_snapshot(rows.get(k, {}))
                   and rows.get(k, {}).get('lookup_checked_at', '') < after(-30 * 86400))
                  or (best_snapshot(rows.get(k, {})) and not capture_current(rows[k], r)
                      and r.get('recapture_after', '') > rows[k].get('lookup_checked_at', '')))}
    lookups = [k for k in pages if rows.get(k, {}).get('lookup_required')
               and not capture_paused
               and not rows[k].get('job_id') and not rows[k].get('candidate')
               and rows[k].get('next_check_at', '') <= now()]
    lookups += select_targets(pages, rows)
    if (isinstance(client.lookup_retry_after, str) and client.lookup_retry_after > now()
            or candidates and isinstance(client.replay_retry_after, str) and client.replay_retry_after > now()):
        lookups = []
    selected = iter((due[:limit] + lookups[:max(0, limit - len(due))])[:limit])

    def read(key):
        # Only the coordinator writes the shared records/shards.
        local = {key: copy.deepcopy(rows[key])} if key in rows else {}
        problem = None
        try:
            process(key, targets[key], local, client, capture=False)
        except ArchiveError as exc:
            problem = client.failure(key, exc) if isinstance(client, Client) else exc
            problem.operation = client.operation
            local[key].update(error=str(problem), status='retry', next_check_at=max(local[key].get('next_check_at', ''), after(problem.cooldown or 3600)))
            if problem.cooldown:
                if problem.operation == 'replay':
                    client.replay_retry_after = local[key]['next_check_at']
                else:
                    client.lookup_retry_after = local[key]['next_check_at']
        return local[key], problem

    with ThreadPoolExecutor(max_workers=4) as pool:
        pending = {}
        while pending or not stopped:
            while not stopped and len(pending) < 4 and time.monotonic() < deadline:
                key = next(selected, None)
                if key is None:
                    stopped = True
                    break
                pending[pool.submit(read, key)] = key
            if not pending:
                break
            done, _ = wait(pending, timeout=1, return_when=FIRST_COMPLETED)
            for future in done:
                key = pending.pop(future)
                row, problem = future.result()
                rows[key] = row
                save_records(rows, {key}, directory)
                completed += 1
                if problem and (problem.cooldown or problem.fatal):
                    stopped = True
                    fatal |= problem.fatal
                    if service_outage(problem):
                        service_pauses[problem.operation] = client.successes[problem.operation]
                    if getattr(problem, 'operation', '') == 'replay':
                        name = 'replay-control.json' if service_outage(problem) else 'control.json'
                        destination = directory / name
                    else:
                        destination = control
                    state = json.loads(destination.read_text()) if destination.exists() else {}
                    state.update(retry_after=max(state.get('retry_after', ''), after(problem.cooldown or 300)), reason=str(problem))
                    destination.write_text(json.dumps(state) + '\n')
                    print(f'Archive lookup paused: {problem}', flush=True)
                print(f'{completed}: {row["status"]} {row["original"]}', flush=True)
            if time.monotonic() >= deadline:
                stopped = True
    print(json.dumps({'looked_up': completed, 'snapshots': sum(valid_snapshot(r) for r in rows.values())}), flush=True)
    outage = any(client.successes[operation] == successes for operation, successes in service_pauses.items())
    return int(fatal) or batch_result(targets, rows, outage)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--limit', type=int, default=100)
    parser.add_argument('--max-seconds', type=int, default=1200)
    parser.add_argument('--capture', action='store_true')
    parser.add_argument('--lookup-pages', action='store_true', help='Inventory existing page captures without submitting saves')
    parser.add_argument('--files-only', action='store_true', help='Capture only identified source files')
    parser.add_argument('--directory', type=Path, default=DIRECTORY)
    parser.add_argument('--url', action='append', help='Only process these known inventory URLs')
    parser.add_argument('--merge-from', type=Path)
    parser.add_argument('--stats', action='store_true')
    parser.add_argument('--min-year', type=int, default=2026)
    args = parser.parse_args()
    if args.limit < 1 or args.max_seconds < 1 or args.min_year < 1999:
        parser.error('Run limits must be positive')
    if args.capture and args.lookup_pages:
        parser.error('Choose capture or page lookup')
    if not (args.stats or args.merge_from):
        try:
            pause = paused_until()
        except ValueError:
            parser.error('POCINDEX_CAPTURE_PAUSED_UNTIL must be a timestamp with a timezone')
        if pause > now():
            print(f'Archive requests paused until {pause}', flush=True)
            return 0
    rows = load_records(args.directory)
    if args.merge_from:
        incoming = load_records(args.merge_from)
        for key, row in incoming.items():
            old = rows.get(key, {})
            if old.get('checked_at', '') > row.get('checked_at', ''):
                merge_verified_snapshots(old, row)
                rows[key] = old
            else:
                merge_verified_snapshots(row, old)
                rows[key] = row
        save_records(rows, set(incoming), args.directory)
        for name in ('control.json', 'lookup-control.json', 'replay-control.json'):
            control = args.merge_from / name
            current = args.directory / name
            if control.exists():
                incoming_control = json.loads(control.read_text())
                existing = json.loads(current.read_text()) if current.exists() else {}
                merged = dict(incoming_control if incoming_control.get('retry_after', '') > existing.get('retry_after', '') else existing)
                if name == 'control.json' and ('capture_interval' in incoming_control or 'capture_interval' in existing):
                    old_pacing = existing.get('pacing_updated_at', '')
                    new_pacing = incoming_control.get('pacing_updated_at', '')
                    if old_pacing != new_pacing:
                        latest = incoming_control if new_pacing > old_pacing else existing
                        merged['capture_interval'] = max(CAPTURE_INTERVAL, latest.get('capture_interval', CAPTURE_INTERVAL))
                        merged['pacing_updated_at'] = latest['pacing_updated_at']
                    else:
                        merged['capture_interval'] = max(CAPTURE_INTERVAL, incoming_control.get('capture_interval', CAPTURE_INTERVAL),
                                                         existing.get('capture_interval', CAPTURE_INTERVAL))
                if name == 'control.json':
                    for field in ('capacity_retry_after', 'capture_retry_after'):
                        if field in incoming_control or field in existing:
                            merged[field] = max(incoming_control.get(field, ''), existing.get(field, ''))
                if merged != existing:
                    current.write_text(json.dumps(merged) + '\n')
        sources = args.merge_from / 'sources.json'
        if sources.exists():
            from archive_sources import save, repository_source
            current = args.directory / 'sources.json'
            merged = json.loads(current.read_text()) if current.exists() else {'version': 1, 'repositories': {}}
            for key, row in json.loads(sources.read_text())['repositories'].items():
                if repository_source(key) and row.get('checked_at', '') >= merged['repositories'].get(key, {}).get('checked_at', ''):
                    merged['repositories'][key] = row
            merged['repositories'] = {k: r for k, r in merged['repositories'].items() if repository_source(k)}
            save(current, merged)
        raw_directory = args.merge_from / 'raw-oids'
        if raw_directory.exists():
            incoming_oids = load_raw_oid_records(raw_directory)
            current_directory = args.directory / 'raw-oids'
            current_oids = load_raw_oid_records(current_directory)
            for key, row in incoming_oids.items():
                old = current_oids.get(key, {})
                if row.get('recovered_at') and row['recovered_at'] > old.get('checked_at', ''):
                    current_oids[key] = row
                elif old.get('recovered_at') and old['recovered_at'] > row.get('checked_at', ''):
                    continue
                elif (row.get('error') == 'oid-conflict' or old.get('error') == 'oid-conflict'
                        or row.get('oid') and old.get('oid') and row['oid'] != old['oid']):
                    current_oids[key] = {'checked_at': max(row.get('checked_at', ''), old.get('checked_at', '')),
                                         'error': 'oid-conflict',
                                         'next_check_at': (max(row.get('next_check_at', ''), old.get('next_check_at', ''))
                                                           or after(7 * 86400))}
                elif row.get('oid') or not old.get('oid') and row.get('checked_at', '') >= old.get('checked_at', ''):
                    current_oids[key] = row
            save_raw_oid_records(current_oids, set(incoming_oids), current_directory)
        return 0
    targets = inventory(args.min_year)
    rows, reassociated = reassociate_verified_sources(rows, targets)
    resumed = set()
    scoped = scoped_source_exclusions()
    # Resume pending captures even when the source revision has changed.
    for key, row in rows.items():
        if key not in targets and (row.get('job_id') or row.get('candidate') or row.get('lookup_required')) and row.get('parent') in targets:
            cves = sorted((set(row.get('cves', [])) & set(targets[row['parent']]['cves']))
                          - revision_excluded_cves(row.get('original', key), scoped))
            if cves:
                targets[key] = {k: v for k, v in row.items() if k in
                    {'original', 'priority', 'parent', 'parent_original', 'parents', 'expected_blobs', 'strict_blobs'}}
                targets[key]['cves'] = cves
                resumed.add(key)
    if resumed:
        bounds = release_bounds(eligible_ledger(args.min_year), skew_minutes=0)
        for key in resumed:
            set_capture_bounds(key, targets[key], bounds)
    if args.stats:
        eligible = eligible_ledger(args.min_year)
        allowed = {identity(row['url']) for row in eligible}
        published = published_snapshots(rows, allowed, release_rows=eligible)
        verified = [row for key, row in rows.items() if key in targets
                    and (snap := best_publishable_snapshot(row))
                    and published.get(row['original'], {}).get('url') == snap['url']]
        published_files = {identity(file['original']) for value in published.values()
                           for file in value.get('files', [])}
        print(json.dumps({'min_year': args.min_year, 'targets': len(targets),
                          'original_urls': sum(not r.get('parent') for r in targets.values()),
                          'source_files': sum(bool(r.get('parent')) for key, r in targets.items() if key not in resumed),
                          'resumed_files': len(resumed),
                          'processed': sum(k in rows for k in targets),
                          'snapshots': sum(bool(best_snapshot(rows.get(k, {}))) for k in targets),
                          'verified_pages': sum(not r.get('parent') for r in verified),
                          'verified_target_files': sum(bool(r.get('parent')) and identity(r['original']) not in resumed
                                                       for r in verified),
                          'verified_files': len(published_files),
                          'states': dict(Counter(rows[k].get('status') for k in targets if k in rows))}, indent=2))
        return 0
    if args.url:
        keys = {identity(url) for url in args.url}
        targets = {key: value for key, value in targets.items() if key in keys}
        if keys - targets.keys():
            parser.error('Requested URL is not in the published-artifact inventory')
    if args.files_only:
        targets = {key: value for key, value in targets.items() if value.get('parent')}
    if reassociated:
        save_records(rows, reassociated, args.directory)
    client = Client(*credentials())
    if args.lookup_pages:
        return lookup_pages(targets, rows, client, args.directory, args.limit, args.max_seconds)
    lookup_control = args.directory / 'lookup-control.json'
    if lookup_control.exists():
        client.lookup_retry_after = json.loads(lookup_control.read_text()).get('retry_after', '')
    replay_control = args.directory / 'replay-control.json'
    if replay_control.exists():
        client.replay_retry_after = json.loads(replay_control.read_text()).get('retry_after', '')
    if args.capture and not client.auth:
        parser.error('Authenticated captures require IA_ACCESS_KEY and IA_SECRET_KEY')
    submitted = max((row.get('submitted_at', '') for row in rows.values()), default='')
    if submitted:
        elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(submitted.replace('Z', '+00:00'))).total_seconds()
        client.last_submit = time.monotonic() - max(0, elapsed)
    control = args.directory / 'control.json'
    state = {}
    if control.exists():
        state = json.loads(control.read_text())
        if state.get('retry_after', '') > now():
            print(f'Waiting for archive cooldown until {state["retry_after"]}', flush=True)
        client.interval = max(client.interval, state.get('capture_interval', CAPTURE_INTERVAL))
        since = max(state.get('retry_after', ''), state.get('pacing_updated_at', ''))
        healthy = sum(bool(r.get('parent')) and bool(best_publishable_snapshot(r)) and r.get('status') == 'available'
                      and r.get('submitted_at', '') > since for r in rows.values())
        if args.capture and healthy >= 10 and client.interval > CAPTURE_INTERVAL:
            client.interval = max(CAPTURE_INTERVAL, client.interval - 15)
            state['pacing_updated_at'] = now()
        if args.capture and state.get('capture_interval') != client.interval:
            state['capture_interval'] = client.interval
            control.write_text(json.dumps(state) + '\n')
    slots = None if args.capture else 1
    capacity_checked = 0.0
    capacity_failures = 0
    capacity_transport_paused = False
    service_pauses = {}
    for key, target in targets.items():
        row = rows.get(key, {})
        if (pinned_file(target['original']) and not exact_blob(target)
                and (row.get('job_id') or row.get('candidate') or row.get('lookup_required'))
                and row.get('next_check_at', '') <= now()):
            process(key, target, rows, client, capture=args.capture, allow_submit=False)
            save_records(rows, {key}, args.directory)
    selected = select_targets(targets, rows, capture=args.capture)
    start = time.monotonic()
    capture_deadline = start + args.max_seconds - min(120, args.max_seconds / 2)
    completed = 0
    last_was_new = False
    file_checks = 0
    last_pending = None
    while time.monotonic() - start < args.max_seconds:
        remaining = args.max_seconds - (time.monotonic() - start)
        if state.get('retry_after', '') > now():
            if state['retry_after'] >= after(remaining):
                print('Archive cooldown extends past this batch deadline', flush=True)
                break
            time.sleep(min(5, remaining))
            continue
        if not args.capture and isinstance(client.lookup_retry_after, str) and client.lookup_retry_after > now():
            replay_ready = client.replay_retry_after <= now()
            selected = [key for key in selected if replay_ready and pinned_file(targets[key]['original'])
                        and replayable_snapshot(rows.get(key, {}), targets[key])]
        hosts = {parse.urlsplit(r['original']).hostname for r in rows.values() if r.get('host_retry_after', '') > now()}
        available = next((key for key in selected if parse.urlsplit(targets[key]['original']).hostname not in hosts), None)
        pending = [key for key in targets if (not pinned_file(targets[key]['original']) or exact_blob(targets[key]))
                   and (rows.get(key, {}).get('job_id') or rows.get(key, {}).get('candidate')
                        or rows.get(key, {}).get('lookup_required'))]
        can_submit = (completed < args.limit and time.monotonic() < capture_deadline
                      and (available is not None or any(k not in resumed
                           and (rows[k].get('lookup_required') or rows[k].get('job_id') and not active_job(rows[k]))
                           and parse.urlsplit(targets[k]['original']).hostname not in hosts for k in pending)))
        capture_blocked = state.get('capture_retry_after', '') > now()
        replay_blocked = client.replay_retry_after > now()
        ready_pending = [key for key in pending if (rows[key].get('next_check_at', '') <= now()
                         or rows[key].get('job_id') and not active_job(rows[key]))
                         and not (replay_blocked and rows[key].get('candidate'))
                         and (not capture_blocked or rows[key].get('candidate'))]
        if (capture_blocked and (args.capture or available is None or completed >= args.limit)
                and state['capture_retry_after'] >= after(remaining)
                and not any(rows[k].get('candidate')
                            and max(rows[k].get('next_check_at', ''), client.replay_retry_after) <= after(remaining)
                            for k in pending)):
            break
        if (args.capture and can_submit and not (ready_pending and last_was_new) and not capture_blocked
                and state.get('capacity_retry_after', '') <= now()
                and (slots is None or time.monotonic() - capacity_checked >= client.interval)):
            capacity_checked = time.monotonic()
            try:
                slots = client.capacity()
                capacity_failures = 0
                capacity_transport_paused = False
            except ArchiveError as exc:
                slots = 0
                capacity_failures += 1
                args.directory.mkdir(parents=True, exist_ok=True)
                if str(exc).startswith('transport-') and not exc.cooldown and not exc.fatal:
                    capacity_transport_paused = True
                    state['capacity_retry_after'] = after(min(300, 30 * 2 ** min(capacity_failures - 1, 4)))
                    control.write_text(json.dumps(state) + '\n')
                    print(f'Archive capacity check deferred; pending captures can continue: {exc}', flush=True)
                elif capture_api_unavailable(exc):
                    if str(exc) == 'service-transport-failures':
                        capacity_transport_paused = True
                    service_pauses[client.operation] = client.successes[client.operation]
                    state['capture_retry_after'] = after(exc.cooldown or 300)
                    control.write_text(json.dumps(state) + '\n')
                    print(f'Archive capture API paused; lookups and verification can continue: {exc}', flush=True)
                    continue
                else:
                    state.update(retry_after=after(exc.cooldown or 300), reason=str(exc), capture_interval=client.interval)
                    control.write_text(json.dumps(state) + '\n')
                    print(f'Archive service requested backoff: {exc}', flush=True)
                    if exc.fatal:
                        return 1
                    continue
        due = ready_pending
        submit_wait = max(0, client.interval - (time.monotonic() - client.last_submit)) if client.last_submit else 0
        room = (bool(slots) and (not args.capture or not capture_blocked) and completed < args.limit
                and (not args.capture or time.monotonic() + submit_wait < capture_deadline))
        counted = False
        if due and (last_was_new or available is None or completed >= args.limit or not room or submit_wait > 0):
            if last_pending is not None and time.monotonic() - last_pending < PENDING_INTERVAL:
                time.sleep(min(remaining, PENDING_INTERVAL - (time.monotonic() - last_pending)))
                continue
            key = min(due, key=lambda k: (
                not (active_job(rows[k]) and (not room or rows[k]['submitted_at'] < after(-3000))),
                bool(targets[k].get('parent')) if file_checks >= 4 else not bool(targets[k].get('parent')),
                not active_job(rows[k]),
                rows[k].get('next_check_at', '')))
            last_pending = time.monotonic()
            file_checks = file_checks + 1 if targets[key].get('parent') else 0
            last_was_new = False
        elif available is not None and completed < args.limit and room:
            key = available
            selected.remove(key)
            completed += 1
            counted = True
            last_was_new = True
        elif pending:
            if ((available is None or completed >= args.limit or time.monotonic() >= capture_deadline)
                    and all(max(rows[k].get('next_check_at', ''), client.replay_retry_after if rows[k].get('candidate') else '')
                            > after(remaining) for k in pending)):
                break
            time.sleep(5)
            continue
        elif available is not None and completed < args.limit and time.monotonic() < capture_deadline:
            time.sleep(5)
            continue
        elif selected and hosts and completed < args.limit and room:
            time.sleep(5)
            continue
        else:
            break
        attempts = rows.get(key, {}).get('attempts', 0)
        submitted = client.last_submit
        try:
            allow_submit = room and key not in resumed and parse.urlsplit(targets[key]['original']).hostname not in hosts
            process(key, targets[key], rows, client, capture=args.capture, directory=args.directory, allow_submit=allow_submit)
            if rows[key].get('status') == 'queued' and key not in selected and key not in resumed:
                selected.insert(0, key)
        except ArchiveError as exc:
            exc = client.failure(key, exc)
            rows[key]['error'] = str(exc)
            rows[key]['status'] = 'retry'
            if exc.fatal:
                print(f'Archive authentication failed: {exc}', flush=True)
                return 1
            if exc.cooldown:
                rows[key]['attempts'] = attempts
                rows[key]['next_check_at'] = (datetime.now(timezone.utc) + timedelta(seconds=exc.cooldown)).strftime('%Y-%m-%dT%H:%M:%SZ')
                save_records(rows, {key}, args.directory)
                if service_outage(exc):
                    service_pauses[client.operation] = client.successes[client.operation]
                if client.operation == 'availability':
                    client.lookup_retry_after = rows[key]['next_check_at']
                    lookup_control.write_text(json.dumps({'retry_after': client.lookup_retry_after, 'reason': str(exc)}) + '\n')
                    print(f'Archive lookups paused; capture jobs can continue: {exc}', flush=True)
                    continue
                if client.operation == 'replay' and service_outage(exc):
                    client.replay_retry_after = rows[key]['next_check_at']
                    replay_control.write_text(json.dumps({'retry_after': client.replay_retry_after, 'reason': str(exc)}) + '\n')
                    print(f'Archive verification paused; capture jobs can continue: {exc}', flush=True)
                    continue
                if client.operation in {'capture', 'capture-status', 'account'} and capture_api_unavailable(exc):
                    state['capture_retry_after'] = rows[key]['next_check_at']
                    control.write_text(json.dumps(state) + '\n')
                    slots = None if args.capture else 1
                    print(f'Archive capture API paused; lookups and verification can continue: {exc}', flush=True)
                    continue
                state.update(retry_after=rows[key]['next_check_at'], reason=str(exc), capture_interval=client.interval)
                if str(exc) == 'http-429' and client.operation == 'capture':
                    state['capture_interval'] = min(120, client.interval * 2)
                    state['pacing_updated_at'] = now()
                control.write_text(json.dumps(state) + '\n')
                client.interval = state['capture_interval']
                slots = None if args.capture else 1
                print(f'Archive service requested backoff during {client.operation}: {exc}', flush=True)
                continue
            if str(exc) in {'response-too-large', 'unsupported-response-encoding', 'invalid-compressed-response'}:
                rows[key].pop('candidate', None)
                rows[key].pop('verify_attempts', None)
                rows[key]['next_check_at'] = after(7 * 86400)
            else:
                rows[key]['next_check_at'] = max(rows[key].get('next_check_at', ''),
                    after(60 if rows[key].get('job_id') or rows[key].get('candidate') else 3600))
            print(f'Archive target deferred during {getattr(client, "operation", "replay")}: {exc}', flush=True)
        finally:
            if args.capture and client.last_submit != submitted:
                if slots is not None:
                    slots = max(0, slots - 1)
                if not counted:
                    completed += 1
            save_records(rows, {key}, args.directory)
        print(f'{completed}: {rows[key]["status"]} {targets[key]["original"]}', flush=True)
    print(json.dumps({'processed': completed, 'snapshots': sum(valid_snapshot(r) for r in rows.values())}))
    outage = args.capture and capacity_transport_paused or any(
        client.successes[operation] == successes for operation, successes in service_pauses.items())
    return batch_result(targets, rows, outage)


if __name__ == '__main__':
    raise SystemExit(main())
