from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError
from urllib.request import Request
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import archive_sources as sources
import archive_pocs as archive

REVISION = 'a' * 40
CVE = 'CVE-2026-1234'
URL = 'https://github.com/owner/poc'
BODY = b"import requests\nresponse = requests.post('http://example.invalid/', data={'payload': 'test'})\n"
BLOB = 'c' * 40


def entry(path, body=BODY):
    return {'path': path, 'type': 'blob', 'mode': '100644', 'size': len(body),
            'sha': hashlib.sha1(b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest()}


def review(path, body, *, cve=CVE, revision=REVISION, repository='owner/poc'):
    return {'path': path, 'sha256': hashlib.sha256(body).hexdigest(), 'cve': cve,
            'revision': revision, 'repository': repository}


class Client:
    def __init__(self, tree, body=BODY, revision=REVISION):
        self.entries, self.body, self.urls = tree, body, []
        self.revision = revision

    def json(self, url):
        self.urls.append(url)
        if '/git/trees/' not in url:
            return {'sha': self.revision}
        expression = unquote(urlsplit(url).path.rsplit('/', 1)[-1])
        prefix = expression.split(':', 1)[1] + '/' if ':' in expression else ''
        entries = [{**e, 'path': e['path'][len(prefix):]} for e in self.entries if e['path'].startswith(prefix)]
        return {'tree': entries, 'truncated': False}

    def read(self, url):
        self.urls.append(url)
        return self.body


class ReviewedClient(Client):
    def __init__(self, bodies):
        super().__init__([entry(path, body) for path, body in bodies.items()])
        self.bodies = bodies

    def json(self, url):
        if '/contents/' in url:
            self.urls.append(url)
            path = unquote(urlsplit(url).path.split('/contents/', 1)[1])
            return {'type': 'file', 'path': path, 'size': len(self.bodies[path]),
                    'sha': entry(path, self.bodies[path])['sha']}
        return super().json(url)

    def read(self, url):
        self.urls.append(url)
        path = unquote(urlsplit(url).path.split('/' + REVISION + '/', 1)[1])
        return self.bodies[path]


class SourceTests(unittest.TestCase):
    def test_sha256_repository_source_is_verified_for_capture(self):
        revision = 'a' * 64
        oid = hashlib.sha256(b'blob ' + str(len(BODY)).encode() + b'\0' + BODY).hexdigest()
        source = {'path': 'poc.py', 'type': 'blob', 'mode': '100644',
                  'size': len(BODY), 'sha': oid}
        result = sources.inspect(self.target, {}, Client([source], revision=revision))
        self.assertTrue(result['complete'])
        self.assertEqual(result['revision'], revision)
        self.assertEqual(result['files'][0]['oid'], oid)

    def setUp(self):
        self.target = {'original': URL, 'cves': [CVE]}
        p = patch.object(sources.source_artifacts, 'load_reviews', return_value=[])
        p.start()
        self.addCleanup(p.stop)

    def test_source_client_follows_same_origin_repository_redirects(self):
        original = 'https://api.github.com/repos/old/poc/commits/HEAD'
        destination = 'https://api.github.com/repositories/123/commits/HEAD'
        observed = []

        class Opener:
            def __init__(self, handler):
                self.handler = handler()

            def open(self, req, **kwargs):
                redirected = self.handler.redirect_request(req, None, 301, '', {}, destination)
                self_test.assertIsNotNone(redirected)
                observed.append(redirected)
                response = BytesIO(b'{"sha":"' + REVISION.encode() + b'"}')
                response.headers = {}
                return response

        self_test = self
        with patch.object(sources.request, 'build_opener', side_effect=Opener):
            self.assertEqual(sources.GitHub('token', 2, 10).json(original)['sha'], REVISION)
        self.assertEqual(observed[0].full_url, destination)
        self.assertEqual(observed[0].get_header('Authorization'), 'Bearer token')

    def test_source_redirects_cannot_forward_credentials_to_another_origin(self):
        req = Request('https://api.github.com/repos/old/poc', headers={'Authorization': 'Bearer token'})
        for destination in ('https://example.org/repo', 'http://api.github.com/repo',
                            'https://api.github.com:8443/repo', 'https://api.github.com@evil.example/repo',
                            'https://raw.githubusercontent.com/owner/poc/main/file.py'):
            with self.subTest(destination=destination):
                self.assertIsNone(sources.GitHubRedirect().redirect_request(req, None, 301, '', {}, destination))

    def test_raw_file_401_does_not_report_invalid_api_credentials(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + REVISION + '/readme.md'
        api = 'https://api.github.com/repos/owner/poc'
        for url in (raw, api):
            with self.subTest(url=url), patch.object(sources.request, 'build_opener') as opener:
                opener.return_value.open.side_effect = HTTPError(url, 401, 'Unauthorized', {}, None)
                client = sources.GitHub('token', 1, 10)
                if url == api:
                    with self.assertRaisesRegex(sources.Deferred, 'github-http-401'):
                        client.read(url)
                else:
                    with self.assertRaises(HTTPError):
                        client.read(url)

    def test_http_503_defers_the_batch_for_api_and_raw_files(self):
        for url in ('https://api.github.com/repos/owner/poc',
                    'https://raw.githubusercontent.com/owner/poc/' + REVISION + '/poc.py'):
            with self.subTest(url=url), patch.object(sources.request, 'build_opener') as opener:
                opener.return_value.open.side_effect = HTTPError(url, 503, 'Unavailable', {}, None)
                with self.assertRaisesRegex(sources.Deferred, 'github-http-503'):
                    sources.GitHub('token', 1, 10).read(url)

    def test_partial_scan_resumes_without_replacing_verified_files(self):
        client = Client([entry('poc.py'), entry('exploit.py')])
        first = sources.inspect(self.target, {}, client, file_limit=1)
        self.assertFalse(first['complete'])
        self.assertEqual(len(first['files']), 1)
        client.urls.clear()
        second = sources.inspect(self.target, first, client, file_limit=1)
        self.assertTrue(second['complete'])
        self.assertEqual(len(second['files']), 2)
        raw = [url for url in client.urls if 'raw.githubusercontent.com' in url]
        self.assertEqual(len(raw), 1)
        self.assertIn('/' + REVISION + '/', raw[0])

    def test_legacy_raw_oid_backfill_is_bounded_and_sharded(self):
        raws = [f'https://raw.githubusercontent.com/owner/poc/{REVISION}/{name}.py' for name in ('one', 'two')]
        targets = {URL: self.target, **{raw: {'original': raw, 'parent': URL, 'cves': [CVE]}
                                             for raw in raws}}
        grouped = sources.unresolved_raw_targets(targets)
        self.assertEqual(set(grouped[URL]), set(raws))
        raw_targets = grouped[URL]
        records = {}

        class ContentsClient:
            def __init__(self):
                self.urls = []

            def json(self, url):
                self.urls.append(url)
                path = unquote(urlsplit(url).path.split('/contents/', 1)[1])
                return {'type': 'file', 'path': path, 'sha': BLOB}

        client = ContentsClient()
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)
            changed = sources.backfill_raw_oids(raw_targets, records, client, limit=1, directory=destination)
            sources.archive.save_raw_oid_records(records, changed, destination)
            saved = sources.archive.load_raw_oid_records(destination)
        self.assertEqual(len(changed), 1)
        self.assertEqual(len(saved), 1)
        self.assertEqual(next(iter(saved.values()))['oid'], BLOB)
        self.assertIn('ref=' + REVISION, client.urls[0])

    def test_direct_pinned_raw_url_gets_an_exact_oid_without_a_parent(self):
        raw = f'https://raw.githubusercontent.com/owner/poc/{REVISION}/standalone.py'
        target = {raw: {'original': raw, 'cves': [CVE]}}
        grouped = sources.unresolved_raw_targets(target)
        self.assertEqual(grouped, {raw: {raw: {'original': raw, 'revision': REVISION,
                                               'path': 'standalone.py'}}})
        client = MagicMock()
        client.json.return_value = {'type': 'file', 'path': 'standalone.py', 'sha': BLOB}
        records = {}
        with tempfile.TemporaryDirectory() as directory:
            sources.backfill_raw_oids(grouped[raw], records, client, limit=1, directory=Path(directory))
            self.assertEqual(sources.archive.load_raw_oid_records(Path(directory))[raw]['oid'], BLOB)
        with patch.object(sources.archive, 'eligible_ledger', return_value=[{'url': raw, 'cve': CVE}]), \
                patch.object(sources.archive, 'load_source_manifests', return_value={}), \
                patch.object(sources.archive, 'load_raw_oids', return_value={raw: BLOB}):
            resolved = sources.archive.inventory()[raw]
        self.assertEqual(resolved['expected_blobs'], [BLOB])
        self.assertTrue(resolved['strict_blobs'])

    def test_raw_oid_backfill_checkpoints_before_budget_pause(self):
        raws = [f'https://raw.githubusercontent.com/owner/poc/{REVISION}/{name}.py' for name in ('one', 'two')]
        raw_targets = {raw: {'original': raw, 'revision': REVISION, 'path': raw.rsplit('/', 1)[1]}
                       for raw in raws}
        records, calls = {}, [0]

        class ContentsClient:
            def json(self, url):
                calls[0] += 1
                if calls[0] == 2:
                    raise sources.Deferred('run-budget')
                path = unquote(urlsplit(url).path.split('/contents/', 1)[1])
                return {'type': 'file', 'path': path, 'sha': BLOB}

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)
            with self.assertRaisesRegex(sources.Deferred, 'run-budget'):
                sources.backfill_raw_oids(raw_targets, records, ContentsClient(), limit=2,
                                          directory=destination)
            saved = sources.archive.load_raw_oid_records(destination)
        self.assertEqual(saved[raws[0]]['oid'], BLOB)
        self.assertNotIn(raws[1], saved)

    def test_raw_oid_backfill_rejects_wrong_path_and_retries_deleted_repo_later(self):
        raw = f'https://raw.githubusercontent.com/owner/poc/{REVISION}/old.py'
        target = {raw: {'original': raw, 'revision': REVISION, 'path': 'old.py'}}

        class WrongPath:
            def json(self, url):
                self.url = url
                return {'type': 'file', 'path': 'other.py', 'sha': BLOB}

        with tempfile.TemporaryDirectory() as directory:
            destination, records = Path(directory), {}
            client = WrongPath()
            sources.backfill_raw_oids(target, records, client, limit=1, directory=destination)
            self.assertIn('ref=' + REVISION, client.url)
            self.assertEqual(records[raw]['error'], 'invalid-contents-response')
            self.assertNotIn('oid', records[raw])

            class Deleted:
                def json(self, url):
                    raise HTTPError(url, 404, 'Not Found', {}, None)

            records = {}
            sources.backfill_raw_oids(target, records, Deleted(), limit=1, directory=destination)
            self.assertEqual(records[raw]['error'], 'github-http-404')
            self.assertGreater(records[raw]['next_check_at'], sources.archive.now())
            skipped = sources.backfill_raw_oids(target, records, object(), limit=1, directory=destination)
            self.assertEqual(skipped, set())
            self.assertEqual(records[raw]['error'], 'github-http-404')

    def test_conflicted_oid_needs_matching_contents_and_raw_bytes_to_recover(self):
        raw = f'https://raw.githubusercontent.com/owner/poc/{REVISION}/poc.py'
        target = {raw: {'original': raw, 'revision': REVISION, 'path': 'poc.py'}}
        records = {raw: {'error': 'oid-conflict', 'checked_at': sources.archive.now()}}
        exact = entry('poc.py')['sha']

        class Contents:
            body = b'wrong bytes'

            def json(self, url):
                return {'type': 'file', 'path': 'poc.py', 'sha': exact}

            def read(self, url):
                self.url = url
                return self.body

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'incoming' / 'raw-oids'
            client = Contents()
            sources.backfill_raw_oids(target, records, client, limit=1, directory=destination)
            self.assertEqual(client.url, raw)
            self.assertEqual(sources.archive.load_raw_oids(destination), {raw: None})
            self.assertGreater(records[raw]['next_check_at'], sources.archive.now())

            records[raw]['next_check_at'] = ''
            client.body = BODY
            sources.backfill_raw_oids(target, records, client, limit=1, directory=destination)
            self.assertEqual(records[raw]['oid'], exact)
            self.assertEqual(records[raw]['recovered_at'], records[raw]['checked_at'])
            self.assertNotIn('error', records[raw])
            self.assertEqual(sources.archive.load_raw_oids(destination), {raw: exact})

            merged = Path(directory) / 'merged'
            sources.archive.save_raw_oid_records(
                {raw: {'error': 'oid-conflict', 'checked_at': sources.archive.after(-3600)}},
                {raw}, merged / 'raw-oids')
            with patch.object(sys, 'argv', ['archive_pocs', '--directory', str(merged),
                                            '--merge-from', str(destination.parent)]):
                self.assertEqual(sources.archive.main(), 0)
            self.assertEqual(sources.archive.load_raw_oids(merged / 'raw-oids'), {raw: exact})

    def test_conflicted_oid_survives_deleted_contents_response(self):
        raw = f'https://raw.githubusercontent.com/owner/poc/{REVISION}/poc.py'
        target = {raw: {'original': raw, 'revision': REVISION, 'path': 'poc.py'}}
        records = {raw: {'error': 'oid-conflict'}}

        class Deleted:
            def json(self, url):
                raise HTTPError(url, 404, 'Not Found', {}, None)

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)
            sources.backfill_raw_oids(target, records, Deleted(), limit=1, directory=destination)
            self.assertEqual(records[raw]['error'], 'oid-conflict')
            self.assertEqual(sources.archive.load_raw_oids(destination), {raw: None})

    def test_powershell_reproduction_is_selected_but_comment_stub_is_not(self):
        body = b'param($Identity, $Password)\nSet-ADAccountPassword -Identity $Identity -NewPassword $Password\n'
        result = sources.inspect(self.target, {}, Client([entry('reproduce.ps1', body)], body))
        self.assertEqual([row['path'] for row in result['files']], ['reproduce.ps1'])
        stub = b'# Set-ADAccountPassword -Identity $Identity -NewPassword $Password\nfunction Invoke-PoC {}\n'
        result = sources.inspect(self.target, {}, Client([entry('reproduce.ps1', stub)], stub))
        self.assertEqual(result['files'], [])
        help_only = b'<#\n.EXAMPLE\nSet-ADAccountPassword -Identity example -Reset\n#>\nfunction Invoke-PoC {}\n'
        result = sources.inspect(self.target, {}, Client([entry('reproduce.ps1', help_only)], help_only))
        self.assertEqual(result['files'], [])

    def test_explicit_nuclei_file_is_preserved_and_siblings_are_not(self):
        body = b'id: CVE-2026-1234\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}/poc"]\n'
        target = {**self.target, 'original': URL + '/blob/main/http/CVE-2026-1234.yaml'}
        client = Client([entry('http/CVE-2026-1234.yaml', body), entry('other.yaml', body)], body)
        result = sources.inspect(target, {}, client)
        self.assertEqual([r['path'] for r in result['files']], ['http/CVE-2026-1234.yaml'])
        self.assertFalse(any('recursive=1' in url for url in client.urls))
        self.assertIn('/git/trees/' + REVISION + '%3Ahttp', client.urls[1])

    def test_pinned_reviewed_file_archives_its_companion_outside_the_scoped_tree(self):
        module = 'modules/exploits/windows/http/cve_2026_1234_rce.py'
        helper = 'lib/exploit/nemesiis_cve_2026_1234.py'
        bodies = {module: b'from lib.exploit.nemesiis_cve_2026_1234 import run\nrun()\n',
                  helper: b'import socket\nsocket.create_connection(("example.invalid", 80))\n'}
        reviews = [review(path, body) for path, body in bodies.items()]
        reviews[1]['companion_only'] = True
        for anchor, companion in ((module, helper), (helper, module)):
            with self.subTest(anchor=anchor), patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews):
                target = {**self.target, 'original': URL + '/blob/' + REVISION + '/' + anchor}
                client = ReviewedClient(bodies)
                result = sources.inspect(target, {}, client)
                self.assertEqual({row['path']: row['cves'] for row in result['files']},
                                 {module: [CVE], helper: [CVE]})
                self.assertEqual(result['candidate_files'], 2)
                self.assertTrue(result['complete'])
                self.assertEqual([url for url in client.urls if '/contents/' in url],
                                 ['https://api.github.com/repos/owner/poc/contents/' + companion + '?ref=' + REVISION])
                self.assertEqual(len([url for url in client.urls if 'raw.githubusercontent.com' in url]), 2)
                self.assertFalse(any('recursive=1' in url for url in client.urls))

    def test_exact_reviewed_large_file_uses_pinned_identity_without_source_download(self):
        path = 'poc.zip'
        size = 86_861_809
        oid = '0b3fc90d01c48c5faff0b3cdff1997e963785c84'
        reviewed = {**review(path, b'reviewed separately'), 'bytes': size, 'git_oid': oid,
                    'sha256': '13a82d57f4b955efb002b2df3308091267b94e3a39d7b8938217fe1ee76031f3'}
        tree = [{'path': path, 'type': 'blob', 'mode': '100644', 'size': size, 'sha': oid}]
        target = {**self.target, 'original': URL + '/blob/' + REVISION + '/' + path}
        with patch.object(sources.source_artifacts, 'load_reviews', return_value=[reviewed]):
            client = Client(tree, body=b'download must not run')
            result = sources.inspect(target, {}, client)
            self.assertTrue(result['complete'])
            self.assertEqual(result['files'], [{'path': path, 'oid': oid,
                                                'bytes': size, 'cves': [CVE]}])
            self.assertFalse(any('raw.githubusercontent.com' in url for url in client.urls))

            client = Client(tree, body=b'download must not run')
            client.entries[0]['sha'] = BLOB
            rejected = sources.inspect(target, {}, client)
            self.assertFalse(rejected['complete'])
            self.assertEqual(rejected['failed_paths'][path], 'source-review-identity-mismatch')
            self.assertEqual(rejected['files'], [])
            self.assertFalse(any('raw.githubusercontent.com' in url for url in client.urls))

    def test_companion_scan_resumes_with_one_file_per_pass(self):
        anchor, helper = 'poc/CVE-2026-1234.py', 'lib/CVE-2026-1234.py'
        bodies = {anchor: BODY, helper: BODY}
        target = {**self.target, 'original': URL + '/blob/' + REVISION + '/' + anchor}
        reviews = [review(path, body) for path, body in bodies.items()]
        with patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews):
            client = ReviewedClient(bodies)
            first = sources.inspect(target, {}, client, file_limit=1)
            self.assertFalse(first['complete'])
            self.assertEqual([row['path'] for row in first['files']], [anchor])
            self.assertFalse(any('/contents/' in url for url in client.urls))
            client.urls.clear()
            second = sources.inspect(target, first, client, file_limit=1)
            self.assertTrue(second['complete'])
            self.assertEqual({row['path'] for row in second['files']}, {anchor, helper})
            self.assertEqual(len([url for url in client.urls if 'raw.githubusercontent.com' in url]), 1)

    def test_companions_need_the_same_repository_cve_and_pinned_revision(self):
        anchor, helper = 'poc/CVE-2026-1234.py', 'lib/CVE-2026-1234.py'
        bodies = {anchor: BODY, helper: BODY}
        reviews = [review(anchor, BODY), review(helper, BODY, cve='CVE-2026-5678'),
                   review(helper, BODY, revision='b' * 40), review(helper, BODY, repository='other/poc')]
        for ref in (REVISION, 'main'):
            with self.subTest(ref=ref), patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews):
                target = {**self.target, 'original': URL + '/blob/' + ref + '/' + anchor}
                client = ReviewedClient(bodies)
                result = sources.inspect(target, {}, client)
                self.assertEqual([row['path'] for row in result['files']], [anchor])
                self.assertEqual(result['candidate_files'], 1)
                self.assertFalse(any('/contents/' in url for url in client.urls))

    def test_companion_review_hash_and_github_oid_must_both_match(self):
        anchor, helper = 'poc/CVE-2026-1234.py', 'lib/CVE-2026-1234.py'
        bodies = {anchor: BODY, helper: BODY}
        target = {**self.target, 'original': URL + '/blob/' + REVISION + '/' + anchor}
        reviews = [review(anchor, BODY), review(helper, BODY)]
        for mismatch in ('review', 'oid'):
            with self.subTest(mismatch=mismatch), patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews):
                client = ReviewedClient(bodies)
                if mismatch == 'review':
                    reviews[1] = review(helper, b'different reviewed bytes')
                else:
                    original_json = client.json

                    def wrong_oid(url):
                        result = original_json(url)
                        if '/contents/' in url:
                            result['sha'] = BLOB
                        return result

                    client.json = wrong_oid
                result = sources.inspect(target, {}, client)
                self.assertEqual([row['path'] for row in result['files']], [anchor])
                self.assertFalse(result['complete'])
                self.assertEqual(result['failed_paths'][helper],
                                 'source-review-hash-mismatch' if mismatch == 'review' else 'source-hash-mismatch')
                reviews[1] = review(helper, BODY)

    def test_companion_failure_survives_a_later_budget_deferral(self):
        anchor, failed, deferred = 'poc.py', 'lib/a.py', 'lib/b.py'
        bodies = {path: BODY for path in (anchor, failed, deferred)}
        target = {**self.target, 'original': URL + '/blob/' + REVISION + '/' + anchor}
        reviews = [review(anchor, BODY), review(failed, b'different reviewed bytes'),
                   review(deferred, BODY)]
        client = ReviewedClient(bodies)
        original_json = client.json

        def exhaust(url):
            if '/contents/' + deferred in url:
                raise sources.Deferred('run-budget')
            return original_json(url)

        client.json = exhaust
        with patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews), \
                self.assertRaisesRegex(sources.Deferred, 'run-budget') as caught:
            sources.inspect(target, {}, client)
        partial = caught.exception.partial
        self.assertEqual(partial['failed_paths'][failed], 'source-review-hash-mismatch')
        self.assertEqual([row['path'] for row in partial['files']], [anchor])
        self.assertEqual(partial['candidate_files'], 3)
        self.assertFalse(partial['complete'])

        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / 'sources.json'
            with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                    patch.object(sources.archive, 'inventory',
                                 return_value={target['original']: {**target, 'priority': ''}}), \
                    patch.object(sources.archive.link_health, 'unavailable', return_value=False), \
                    patch.object(sources, 'inspect', side_effect=caught.exception), \
                    patch.object(sys, 'argv', ['archive_sources', '--manifest', str(manifest)]):
                self.assertEqual(sources.main(), 1)
            saved = json.loads(manifest.read_text())['repositories'][target['original']]
            self.assertEqual(saved['failed_paths'][failed], 'source-review-hash-mismatch')

    def test_bad_anchor_review_hash_blocks_companion(self):
        anchor, helper = 'poc/CVE-2026-1234.py', 'lib/CVE-2026-1234.py'
        bodies = {anchor: BODY, helper: BODY}
        target = {**self.target, 'original': URL + '/blob/' + REVISION + '/' + anchor}
        reviews = [{**review(anchor, b'different reviewed bytes'), 'id': 'primary'},
                   {**review(helper, BODY), 'id': 'helper', 'companion_only': True}]
        with patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews):
            client = ReviewedClient(bodies)
            result = sources.inspect(target, {}, client)
        self.assertEqual(result['files'], [])
        self.assertFalse(result['complete'])
        self.assertEqual(result['failed_paths'][anchor], 'source-review-hash-mismatch')
        self.assertFalse(any('/contents/' in url for url in client.urls))

        # A transient retry must not replace the reviewed integrity failure.
        retry = ReviewedClient(bodies)
        retry.read = MagicMock(side_effect=TimeoutError('timed out'))
        with patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews):
            result = sources.inspect(target, result, retry)
        retry.read.assert_called_once()
        self.assertEqual(result['failed_paths'][anchor], 'source-review-hash-mismatch')

        # A later exact Git OID must not override the preserved reviewed SHA-256 failure.
        parent = target['original']
        raw = f'https://raw.githubusercontent.com/owner/poc/{REVISION}/{anchor}'
        actual_oid = entry(anchor, BODY)['sha']
        manifest = {archive.identity(parent): result}
        recorded = {'original': raw, 'parent': archive.identity(parent), 'cves': [CVE],
                    'expected_blobs': [actual_oid], 'strict_blobs': True,
                    'snapshot': {'url': archive.snapshot_url(raw, '20261213000000'),
                                 'timestamp': '20261213000000', 'verified_at': archive.now(),
                                 'blob': actual_oid}}
        self.assertEqual(archive.source_selection(recorded, parent, manifest, {archive.identity(raw): actual_oid}), {})
        root_manifest = {archive.identity(URL): result}
        self.assertEqual(archive.source_selection(recorded, parent, root_manifest,
                                                  {archive.identity(raw): actual_oid}), {})
        companion_failure = {**result, 'failed_paths': {helper: 'source-review-hash-mismatch'}}
        self.assertNotEqual(archive.source_selection(recorded, parent,
                            {archive.identity(parent): companion_failure},
                            {archive.identity(raw): actual_oid}), {})
        helper_raw = f'https://raw.githubusercontent.com/owner/poc/{REVISION}/{helper}'
        helper_recorded = {**recorded, 'original': helper_raw,
                           'snapshot': {'url': archive.snapshot_url(helper_raw, '20261213000000'),
                                        'timestamp': '20261213000000', 'verified_at': archive.now(),
                                        'blob': actual_oid}}
        unrelated_parent = URL + '/blob/' + REVISION + '/unreviewed.py'
        unrelated_failure = {**companion_failure, 'original': unrelated_parent}
        stale_parent = URL + '/blob/' + 'b' * 40 + '/' + anchor
        stale_failure = {**companion_failure, 'original': stale_parent, 'revision': 'b' * 40}
        decoys = [
            {'malformed-key': companion_failure},
            {archive.identity(unrelated_parent): unrelated_failure},
            {archive.identity(stale_parent): stale_failure},
        ]
        with patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews):
            self.assertEqual(archive.source_selection(helper_recorded, parent,
                             {archive.identity(parent): companion_failure},
                             {archive.identity(helper_raw): actual_oid}), {})
            for decoy in decoys:
                self.assertNotEqual(archive.source_selection(helper_recorded, parent, decoy,
                                    {archive.identity(helper_raw): actual_oid}), {})
        with patch.object(archive, 'eligible_ledger', return_value=[{'url': parent, 'cve': CVE}]), \
                patch.object(archive, 'load_source_manifests', return_value=manifest), \
                patch.object(archive, 'load_raw_oids', return_value={archive.identity(raw): actual_oid}), \
                patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews), \
                patch.object(archive.link_health, 'unavailable', return_value=True):
            self.assertEqual(set(archive.inventory()), {archive.identity(parent)})
            self.assertEqual(archive.published_snapshots({archive.identity(raw): recorded},
                                                         {archive.identity(parent)}), {})
            self.assertFalse(archive.archived_fallbacks({archive.identity(raw): recorded}).get(CVE))

    def test_pinned_shared_file_uses_only_exact_reviewed_cves(self):
        path = 'advantech/webaccess_scada/webaccess_832_cve-2018-15705.py'
        first, second, unrelated = 'CVE-2018-15705', 'CVE-2018-15707', 'CVE-2018-15708'
        target = {'original': URL + '/blob/' + REVISION + '/' + path,
                  'cves': [first, second, unrelated]}
        reviews = [review(path, BODY, cve=first), review(path, BODY, cve=second)]
        old = {'scan_version': sources.SCAN_VERSION, 'revision': REVISION,
               'cves': sorted(target['cves']), 'complete': True, 'companion_digest': '',
               'next_check_at': sources.archive.after(86400)}
        with patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews):
            self.assertTrue(sources.companion_reviews_changed(target, old, reviews))
            result = sources.inspect(target, old, ReviewedClient({path: BODY}))
        self.assertTrue(result['complete'])
        self.assertEqual(result['files'][0]['cves'], [first, second])
        self.assertEqual(result['candidate_files'], 1)

        reviews[1] = review(path, b'different reviewed bytes', cve=second)
        with patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews):
            rejected = sources.inspect(target, {}, ReviewedClient({path: BODY}))
        self.assertFalse(rejected['complete'])
        self.assertEqual(rejected['files'], [])
        self.assertEqual(rejected['failed_paths'][path], 'source-review-hash-mismatch')

    def test_folder_link_reads_only_its_subtree(self):
        target = {**self.target, 'original': URL + '/tree/main/lab'}
        client = Client([entry('lab/poc.py'), entry('outside/poc.py')])
        result = sources.inspect(target, {}, client)
        self.assertEqual([r['path'] for r in result['files']], ['lab/poc.py'])
        self.assertIn('/git/trees/' + REVISION + '%3Alab?recursive=1', client.urls[1])

    def test_wrong_source_bytes_never_enter_capture_queue(self):
        result = sources.inspect(self.target, {}, Client([entry('poc.py')], b'Not Found'))
        self.assertEqual(result['files'], [])
        self.assertEqual(result['error'], 'source-hash-mismatch')
        self.assertFalse(result['complete'])

    def test_rule_upgrade_keeps_an_unchanged_files_existing_pinned_url(self):
        old = {'scan_version': 1, 'revision': 'b' * 40, 'cves': [CVE],
               'files': [{'path': 'poc.py', 'oid': entry('poc.py')['sha'], 'cves': [CVE]}]}
        result = sources.inspect(self.target, old, Client([entry('poc.py')]))
        self.assertEqual(result['revision'], REVISION)
        self.assertEqual(result['files'][0]['revision'], old['revision'])

    def test_completed_v5_without_companions_checks_only_the_commit(self):
        old = sources.inspect(self.target, {}, Client([entry('poc.py')]))
        old['scan_version'] = 5
        client = Client([entry('poc.py')])
        result = sources.inspect(self.target, old, client)
        self.assertEqual(result['scan_version'], sources.SCAN_VERSION)
        self.assertEqual(result['files'], old['files'])
        self.assertEqual(client.urls, ['https://api.github.com/repos/owner/poc/commits/HEAD'])

    def test_completed_v5_with_new_companion_rescans(self):
        anchor, helper = 'poc/CVE-2026-1234.py', 'lib/CVE-2026-1234.py'
        target = {**self.target, 'original': URL + '/blob/' + REVISION + '/' + anchor}
        bodies = {anchor: BODY, helper: BODY}
        old = {'scan_version': 5, 'revision': REVISION, 'cves': [CVE], 'complete': True,
               'files': [{'path': anchor, 'oid': entry(anchor)['sha'], 'bytes': len(BODY), 'cves': [CVE]}],
               'checked_paths': [anchor], 'checked_oids': {anchor: entry(anchor)['sha']}}
        reviews = [review(path, body) for path, body in bodies.items()]
        with patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews):
            client = ReviewedClient(bodies)
            result = sources.inspect(target, old, client)
        self.assertEqual(result['scan_version'], sources.SCAN_VERSION)
        self.assertEqual({row['path'] for row in result['files']}, {anchor, helper})
        self.assertTrue(any('/git/trees/' in url for url in client.urls))
        self.assertTrue(any('/contents/' in url for url in client.urls))

    def test_readme_upgrade_keeps_checked_files_and_discovers_reproduction(self):
        body = f'# {CVE} proof of concept\n\n```sh\ncurl "http://example.invalid/?cmd=id"\n```\n'.encode()
        for name in ('README.markdown', 'readme.txt'):
            with self.subTest(name=name):
                old = sources.inspect(self.target, {}, Client([entry('poc.py')]))
                old['scan_version'] = 4
                client = Client([entry('poc.py'), entry(name, body)], body)
                result = sources.inspect(self.target, old, client)
                self.assertEqual({row['path'] for row in result['files']}, {'poc.py', name})
                self.assertTrue(result['complete'])
                raw = [url for url in client.urls if 'raw.githubusercontent.com' in url]
                self.assertEqual(len(raw), 1)
                self.assertTrue(raw[0].endswith('/' + name))
                client.urls.clear()
                sources.inspect(self.target, result, client)
                self.assertEqual(len(client.urls), 1)

        stub = f'# {CVE}\nA proof of concept will be released later.\n'.encode()
        result = sources.inspect(self.target, {}, Client([entry('README.txt', stub)], stub))
        self.assertEqual(result['files'], [])

    def test_head_change_keeps_rejected_paths_checked_when_their_bytes_are_unchanged(self):
        body = b'# incomplete reproduction\npass\n'
        tree = [entry('a.py', body), entry('z.py', body)]
        first = sources.inspect(self.target, {}, Client(tree, body), file_limit=1)
        self.assertEqual(first['files'], [])
        client = Client(tree, body, revision='b' * 40)
        second = sources.inspect(self.target, first, client, file_limit=1)
        raw = [url for url in client.urls if 'raw.githubusercontent.com' in url]
        self.assertEqual(len(raw), 1)
        self.assertTrue(raw[0].endswith('/z.py'))
        self.assertTrue(second['complete'])

    def test_rule_upgrade_respects_discovery_error_backoff(self):
        for version in (None, 1):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'sources.json'
                row = {'error': 'HTTPError', 'next_check_at': sources.archive.after(86400)}
                if version is not None:
                    row['scan_version'] = version
                path.write_text(json.dumps({'version': 1, 'repositories': {URL: row}}))
                with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                        patch.object(sources.archive, 'inventory', return_value={URL: {**self.target, 'priority': ''}}), \
                        patch.object(sources.archive.link_health, 'unavailable', return_value=False), \
                        patch.object(sources, 'inspect') as inspect, \
                        patch.object(sys, 'argv', ['archive_sources', '--manifest', str(path)]):
                    self.assertEqual(sources.main(), 0)
                inspect.assert_not_called()

    def test_completed_v5_scan_is_forced_due_only_for_a_new_pinned_companion(self):
        anchor, helper = 'poc/CVE-2026-1234.py', 'lib/CVE-2026-1234.py'
        anchor_url = URL + '/blob/' + REVISION + '/' + anchor
        helper_url = URL + '/blob/' + REVISION + '/' + helper
        legacy_url = URL + '/tree/main/legacy'
        reviews = [review(anchor, BODY), review(helper, BODY)]
        future = sources.archive.after(86400)
        v5 = {'scan_version': 5, 'revision': REVISION, 'cves': [CVE],
              'complete': True, 'next_check_at': future}
        anchors, companions = sources.reviewed_companions(
            {'original': helper_url, 'cves': [CVE]}, 'owner/poc', REVISION,
            helper_url.split('/')[3:], reviews)
        current = {**v5, 'scan_version': sources.SCAN_VERSION,
                   'companion_digest': sources.companion_digest(anchors, companions)}
        manifests = {URL: v5, anchor_url: v5, helper_url: current,
                     legacy_url: {**v5, 'scan_version': 4}}
        inventory = {url: {'original': url, 'cves': [CVE], 'priority': ''} for url in manifests}
        captured = {}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'sources.json'
            path.write_text(json.dumps({'version': 1, 'repositories': manifests}))
            with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                    patch.object(sources.archive, 'inventory', return_value=inventory), \
                    patch.object(sources.archive.link_health, 'unavailable', return_value=False), \
                    patch.object(sources.source_artifacts, 'load_reviews', return_value=reviews), \
                    patch.object(sources.archive, 'select_targets',
                                 side_effect=lambda targets, due: captured.update(due) or []), \
                    patch.object(sys, 'argv', ['archive_sources', '--manifest', str(path)]):
                self.assertEqual(sources.main(), 0)
        self.assertEqual(captured[URL]['next_check_at'], future)
        self.assertEqual(captured[anchor_url]['next_check_at'], '')
        self.assertEqual(captured[helper_url]['next_check_at'], future)
        self.assertEqual(captured[legacy_url]['next_check_at'], '')

    def test_service_failure_checkpoints_and_fails_the_workflow(self):
        for reason, status in (('github-http-401', 1), ('github-http-429', 0), ('github-http-503', 1)):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'sources.json'
                with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                        patch.object(sources.archive, 'inventory', return_value={URL: {**self.target, 'priority': ''}}), \
                        patch.object(sources.archive.link_health, 'unavailable', return_value=False), \
                        patch.object(sources, 'inspect', side_effect=sources.Deferred(reason)), \
                        patch.object(sys, 'argv', ['archive_sources', '--manifest', str(path)]):
                    self.assertEqual(sources.main(), status)
                saved = json.loads(path.read_text())['repositories'][URL]
                self.assertEqual(saved['error'], reason)

    def test_reviewed_source_hash_mismatch_checkpoints_and_fails_the_workflow(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'sources.json'
            mismatch = {'original': URL, 'complete': False, 'files': [],
                        'failed_paths': {'poc.py': 'source-review-hash-mismatch'}}
            with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                    patch.object(sources.archive, 'inventory', return_value={URL: {**self.target, 'priority': ''}}), \
                    patch.object(sources.archive.link_health, 'unavailable', return_value=False), \
                    patch.object(sources, 'inspect', return_value=mismatch), \
                    patch.object(sys, 'argv', ['archive_sources', '--manifest', str(path)]):
                self.assertEqual(sources.main(), 1)
            saved = json.loads(path.read_text())['repositories'][URL]
            self.assertEqual(saved['failed_paths']['poc.py'], 'source-review-hash-mismatch')

    def test_raw_oid_service_failure_preserves_completed_checkpoint(self):
        first = f'https://raw.githubusercontent.com/owner/poc/{REVISION}/first.py'
        second = f'https://raw.githubusercontent.com/owner/poc/{REVISION}/second.py'
        inventory = {URL: self.target, **{raw: {'original': raw, 'parent': URL, 'cves': [CVE]}
                                           for raw in (first, second)}}

        def contents(url):
            if '/first.py?' in url:
                return {'type': 'file', 'path': 'first.py', 'sha': BLOB}
            raise sources.Deferred('github-http-503')

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'raw-oids'
            with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                    patch.object(sources.archive, 'inventory', return_value=inventory), \
                    patch.object(sources.GitHub, 'json', side_effect=contents), \
                    patch.object(sys, 'argv', ['archive_sources', '--raw-oids',
                                               '--raw-oids-directory', str(destination)]):
                self.assertEqual(sources.main(), 1)
            self.assertEqual(sources.archive.load_raw_oids(destination), {first: BLOB})

    def test_all_malformed_raw_oid_responses_checkpoint_and_fail_the_batch(self):
        raws = [f'https://raw.githubusercontent.com/owner/poc/{REVISION}/{name}.py'
                for name in ('first', 'second')]
        inventory = {URL: self.target, **{raw: {'original': raw, 'parent': URL, 'cves': [CVE]}
                                           for raw in raws}}

        def malformed():
            response = BytesIO(b'not-json')
            response.headers = {}
            return response

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'raw-oids'
            with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                    patch.object(sources.archive, 'inventory', return_value=inventory), \
                    patch.object(sources.request, 'build_opener') as opener, \
                    patch.object(sys, 'argv', ['archive_sources', '--raw-oids',
                                               '--raw-oids-directory', str(destination)]):
                opener.return_value.open.side_effect = lambda *args, **kwargs: malformed()
                self.assertEqual(sources.main(), 1)
            saved = sources.archive.load_raw_oid_records(destination)
            self.assertEqual(set(saved), set(raws))
            self.assertTrue(all(row['error'] == 'JSONDecodeError' for row in saved.values()))

    def test_all_malformed_repository_responses_checkpoint_and_fail_the_batch(self):
        other = URL + '-other'
        inventory = {key: {'original': key, 'cves': [CVE], 'priority': ''} for key in (URL, other)}

        def malformed():
            response = BytesIO(b'not-json')
            response.headers = {}
            return response

        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / 'sources.json'
            with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                    patch.object(sources.archive, 'inventory', return_value=inventory), \
                    patch.object(sources.archive.link_health, 'unavailable', return_value=False), \
                    patch.object(sources.request, 'build_opener') as opener, \
                    patch.object(sys, 'argv', ['archive_sources', '--manifest', str(manifest)]):
                opener.return_value.open.side_effect = lambda *args, **kwargs: malformed()
                self.assertEqual(sources.main(), 1)
            saved = json.loads(manifest.read_text())['repositories']
            self.assertEqual(set(saved), set(inventory))
            self.assertTrue(all(row['error'] == 'JSONDecodeError' for row in saved.values()))

    def test_all_structurally_invalid_repository_responses_checkpoint_and_fail_the_batch(self):
        other = URL + '-other'
        inventory = {key: {'original': key, 'cves': [CVE], 'priority': ''} for key in (URL, other)}

        def invalid():
            response = BytesIO(b'{}')
            response.headers = {}
            return response

        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / 'sources.json'
            with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                    patch.object(sources.archive, 'inventory', return_value=inventory), \
                    patch.object(sources.archive.link_health, 'unavailable', return_value=False), \
                    patch.object(sources.request, 'build_opener') as opener, \
                    patch.object(sys, 'argv', ['archive_sources', '--manifest', str(manifest)]):
                opener.return_value.open.side_effect = lambda *args, **kwargs: invalid()
                self.assertEqual(sources.main(), 1)
            saved = json.loads(manifest.read_text())['repositories']
            self.assertEqual(set(saved), set(inventory))
            self.assertTrue(all(row['error'] == 'ValueError' for row in saved.values()))

    def test_complete_github_transport_outage_fails_both_discovery_batches(self):
        raw = f'https://raw.githubusercontent.com/owner/poc/{REVISION}/poc.py'
        inventory = {URL: {**self.target, 'priority': ''},
                     raw: {'original': raw, 'parent': URL, 'cves': [CVE]}}
        for raw_mode in (False, True):
            with self.subTest(raw_mode=raw_mode), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                manifest, oids = path / 'sources.json', path / 'raw-oids'
                flags = ['--raw-oids', '--raw-oids-directory', str(oids)] if raw_mode else ['--manifest', str(manifest)]
                with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                        patch.object(sources.archive, 'inventory', return_value=inventory), \
                        patch.object(sources.archive.link_health, 'unavailable', return_value=False), \
                        patch.object(sources.request, 'build_opener') as opener, \
                        patch.object(sys, 'argv', ['archive_sources', *flags]):
                    opener.return_value.open.side_effect = ConnectionResetError('GitHub unavailable')
                    self.assertEqual(sources.main(), 1)
                if raw_mode:
                    saved = sources.archive.load_raw_oid_records(oids)[raw]
                else:
                    saved = json.loads(manifest.read_text())['repositories'][URL]
                self.assertEqual(saved['error'], 'ConnectionResetError')
                self.assertGreater(saved['next_check_at'], sources.archive.now())

    def test_transport_failure_after_a_successful_response_keeps_batch_successful(self):
        other = URL + '-other'
        inventory = {key: {'original': key, 'cves': [CVE], 'priority': ''} for key in (URL, other)}
        response = BytesIO(b'{}')
        response.headers = {}

        def inspect(target, old, client):
            client.read('https://api.github.com/repos/owner/poc')
            return {'files': [], 'checked_at': sources.archive.now(), 'next_check_at': sources.archive.after(86400)}

        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / 'sources.json'
            with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                    patch.object(sources.archive, 'inventory', return_value=inventory), \
                    patch.object(sources.archive.link_health, 'unavailable', return_value=False), \
                    patch.object(sources, 'inspect', side_effect=inspect), \
                    patch.object(sources.request, 'build_opener') as opener, \
                    patch.object(sys, 'argv', ['archive_sources', '--manifest', str(manifest)]):
                opener.return_value.open.side_effect = [response, ConnectionResetError('GitHub unavailable')]
                self.assertEqual(sources.main(), 0)
            saved = json.loads(manifest.read_text())['repositories']
            self.assertEqual(len(saved), 2)
            self.assertEqual(sum(row.get('error') == 'ConnectionResetError' for row in saved.values()), 1)

    def test_raw_oid_cli_does_not_rewrite_the_large_source_manifest(self):
        raw = f'https://raw.githubusercontent.com/owner/poc/{REVISION}/old.py'
        inventory = {URL: self.target, raw: {'original': raw, 'parent': URL, 'cves': [CVE]}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, destination = root / 'sources.json', root / 'raw-oids'
            manifest.write_text('{"version":1,"repositories":{}}\n')
            before = manifest.read_bytes()

            def backfill(targets, records, client, **kwargs):
                records[raw] = {'oid': BLOB, 'checked_at': sources.archive.now()}
                return {raw}

            with patch.dict(os.environ, {'GITHUB_TOKEN': 'dummy'}), \
                    patch.object(sources.archive, 'inventory', return_value=inventory), \
                    patch.object(sources, 'backfill_raw_oids', side_effect=backfill), \
                    patch.object(sys, 'argv', ['archive_sources', '--raw-oids', '--manifest', str(manifest),
                                               '--raw-oids-directory', str(destination)]):
                self.assertEqual(sources.main(), 0)
            self.assertEqual(manifest.read_bytes(), before)
            self.assertEqual(sources.archive.load_raw_oids(destination), {raw: BLOB})

    def test_poc_covering_two_published_cves_is_not_rejected_by_its_filename(self):
        target = {**self.target, 'cves': [CVE, 'CVE-2026-5678']}
        result = sources.inspect(target, {}, Client([entry('CVE-2026-1234-CVE-2026-5678.py')]))
        self.assertEqual(result['files'][0]['cves'], target['cves'])

    def test_named_file_does_not_inherit_its_sibling_cve(self):
        target = {**self.target, 'cves': [CVE, 'CVE-2026-5678']}
        result = sources.inspect(target, {}, Client([entry('CVE-2026-1234.py')]))
        self.assertEqual(result['files'][0]['cves'], [CVE])

    def test_issues_do_not_archive_unrelated_repository_code(self):
        self.assertTrue(sources.repository_source(URL))
        self.assertTrue(sources.repository_source(URL + '/blob/main/poc.py'))
        self.assertFalse(sources.repository_source(URL + '/issues/1'))
        self.assertFalse(sources.repository_source(URL + '/pull/2'))

    def test_scan_rejects_placeholders_and_ignores_vendored_code(self):
        client = Client([entry('poc.py'), entry('node_modules/poc.py')], b'pass\n')
        client.entries[0] = entry('poc.py', b'pass\n')
        result = sources.inspect(self.target, {}, client)
        self.assertEqual(result['files'], [])
        self.assertEqual(result['candidate_files'], 1)
        self.assertTrue(result['complete'])

    def test_collection_files_need_their_own_cve_association(self):
        other = 'CVE-2026-5678'
        target = {**self.target, 'cves': [CVE, other]}
        tree = [entry(f'CVE-2025-{i}/poc.py') for i in range(1000, 1006)]
        tree += [entry(f'{CVE}/poc.py'), entry(f'{other}/poc.py'), entry('shared/client.py')]
        result = sources.inspect(target, {}, Client(tree))
        self.assertEqual({r['path']: r['cves'] for r in result['files']},
                         {f'{CVE}/poc.py': [CVE], f'{other}/poc.py': [other]})

    def test_collection_can_associate_an_unnamed_file_from_its_content(self):
        body = b'# CVE-2026-1234 reproduction\n' + BODY
        tree = [entry(f'CVE-2025-{i}/poc.py', body) for i in range(1000, 1006)]
        tree.append(entry('product/trigger.py', body))
        result = sources.inspect(self.target, {}, Client(tree, body))
        self.assertEqual(result['files'][0]['cves'], [CVE])

    def test_urllib_reproduction_is_not_mistaken_for_a_stub(self):
        for call in (b'urllib.request.urlopen(req)', b'urlopen(req)'):
            body = b'import urllib.request\nreq = urllib.request.Request(url, data=payload)\n' + call
            with self.subTest(call=call):
                result = sources.inspect(self.target, {}, Client([entry('fastjson_exp.py', body)], body))
                self.assertEqual([r['path'] for r in result['files']], ['fastjson_exp.py'])

    def test_unsent_request_is_not_a_reproduction(self):
        body = b'import urllib.request\nreq = urllib.request.Request(url, data=payload)\n'
        result = sources.inspect(self.target, {}, Client([entry('poc.py', body)], body))
        self.assertEqual(result['files'], [])

    def test_multiline_curl_reproduction_with_variable_target_is_retained(self):
        body = b'#!/bin/sh\nBASE_URL="$1"\ncurl -s -o /dev/null \\\n  "${BASE_URL}&payload=${2}"\n'
        result = sources.inspect(self.target, {}, Client([entry('poc/poc.sh', body)], body))
        self.assertEqual([r['path'] for r in result['files']], ['poc/poc.sh'])

    def test_named_reproductions_precede_library_code_and_readmes(self):
        paths = ['README.md', 'a/library.py', 'env/fastjson_exp.py', 'poc_example.py', f'{CVE}.py']
        selected = sources.candidate_paths([entry(path) for path in paths], self.target)
        self.assertEqual([r['path'] for r in selected],
                         [f'{CVE}.py', 'env/fastjson_exp.py', 'poc_example.py', 'a/library.py', 'README.md'])

    def test_large_tree_keeps_entrypoints_and_documented_files_not_vendor_code(self):
        paths = [f'packages/payload/src/lib{i}.ts' for i in range(101)]
        paths += ['env/fastjson_exp.py', 'env/fcgi.py', 'demo/run.py', 'README.md',
                  'vendorlib/README.md', 'packages/app/payload.config.ts', f'{CVE}/main.c']
        selected = sources.candidate_paths([entry(path) for path in paths], self.target,
                                           'Run python demo/run.py to reproduce the issue.')
        self.assertEqual({r['path'] for r in selected},
                         {'env/fastjson_exp.py', 'env/fcgi.py', 'demo/run.py', 'README.md', f'{CVE}/main.c'})

    def test_large_collection_does_not_cap_the_number_of_reproductions(self):
        paths = [f'{CVE}/poc{i}.py' for i in range(150)]
        self.assertEqual(len(sources.candidate_paths([entry(path) for path in paths], self.target)), 150)

    def test_large_tree_uses_alternate_readme_to_find_the_documented_reproducer(self):
        for name in ('README.markdown', 'readme.txt'):
            with self.subTest(name=name):
                readme = f'# {CVE}\nRun python demo/run.py to reproduce the issue.\n'.encode()
                tree = [entry(f'packages/src/lib{i}.py') for i in range(101)]
                tree += [entry('demo/run.py'), entry(name, readme)]
                client = Client(tree)
                def read(url):
                    client.urls.append(url)
                    return readme if url.endswith('/' + name) else BODY
                client.read = read
                result = sources.inspect(self.target, {}, client)
                self.assertEqual([row['path'] for row in result['files']], ['demo/run.py'])
                self.assertTrue(result['complete'])
                self.assertFalse(any('/packages/' in url for url in client.urls))

    def test_alternate_readme_cannot_hide_existing_reproduction_in_large_tree(self):
        doc = f'# {CVE}\nRun python demo/run.py to reproduce the issue.\n'.encode()
        notes = b'Packaging notes only.\n'
        for alternate, documented in (('README.txt', 'readme.md'), ('README.markdown', 'README.md')):
            with self.subTest(alternate=alternate):
                tree = sorted([entry(alternate, notes), entry(documented, doc), entry('demo/run.py')]
                              + [entry(f'packages/src/lib{i}.py') for i in range(101)], key=lambda e: e['path'])
                client = Client(tree)
                def read(url):
                    client.urls.append(url)
                    return doc if url.endswith('/' + documented) else notes if url.endswith('/' + alternate) else BODY
                client.read = read
                result = sources.inspect(self.target, {}, client)
                self.assertEqual([row['path'] for row in result['files']], ['demo/run.py'])
                result['scan_version'] = 4
                client.revision = 'b' * 40
                upgraded = sources.inspect(self.target, result, client)
                self.assertEqual([row['path'] for row in upgraded['files']], ['demo/run.py'])
                self.assertEqual(upgraded['files'][0]['revision'], REVISION)


if __name__ == '__main__':
    unittest.main()
