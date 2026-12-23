from __future__ import annotations

from contextlib import ExitStack, redirect_stdout
import json
from io import StringIO
import io
import sys
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import audit_poc_links as audit
import build_site
import link_health as health
import source_artifacts
import sync_repo_metadata as metadata
import update_cves


class LinkHealthTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.index = self.root / 'index'
        self.index.mkdir()
        self.cves = self.root / 'cves'
        (self.cves / '2026').mkdir(parents=True)
        self.state = self.index / 'link_health.json'
        self.patch = patch.object(health, 'STATE', self.state)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        state_patch = patch.object(metadata, 'STATE', self.index / 'repo_metadata_state.json')
        state_patch.start()
        self.addCleanup(state_patch.stop)
        summary_patch = patch.dict(metadata.os.environ, {'GITHUB_STEP_SUMMARY': ''})
        summary_patch.start()
        self.addCleanup(summary_patch.stop)
        health.load.cache_clear()
        self.addCleanup(health.load.cache_clear)

    def test_daily_audit_commits_verified_retry_state(self):
        workflow = (Path(__file__).resolve().parents[1] / '.github/workflows/audit_poc_links.yml').read_text()
        self.assertIn('.github/repo_metadata_state.json', workflow.split('paths:', 1)[1].split('\n\n', 1)[0])

    def test_audit_keeps_archive_only_repository_metadata_without_pruning_snapshot(self):
        archive = ('https://web.archive.org/web/20261220000000/'
                   'https://github.com/owner/archived/blob/main/poc.py')
        raw_archive = ('https://web.archive.org/web/20261220000000/'
                       'https://raw.githubusercontent.com/owner/raw-only/main/poc.py')
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- {archive}\n- {raw_archive}\n')
        with patch.object(audit, 'CVES', self.cves):
            prunable, referenced = audit.collect_repositories()
        self.assertEqual(prunable, {})
        self.assertEqual(referenced, {'owner/archived', 'owner/raw-only'})
        cache = self.index / 'repo_meta.json'
        cache.write_text('{"owner/archived":[1,"2026-12-19"],"owner/raw-only":[2,"2026-12-19"]}')
        with patch.object(audit, 'REPO_META', cache):
            self.assertEqual(audit.save_metadata({}, referenced, dry_run=False), 2)
        self.assertEqual(json.loads(cache.read_text()), {'owner/archived': [1, '2026-12-19'],
                                                        'owner/raw-only': [2, '2026-12-19']})

    def test_audit_verified_reading_clears_obsolete_metadata_retry(self):
        state = self.index / 'repo_metadata_state.json'
        state.write_text(json.dumps({'cursor': 'owner/older', 'retries': {
            'owner/recovered': {'attempts': 1, 'after': '9999-01-01T00:00:00+00:00',
                                'unverified': True},
            'owner/remaining': {'attempts': 1, 'after': '9999-01-01T00:00:00+00:00',
                                'unverified': True}}}))
        cache = self.index / 'repo_meta.json'
        cache.write_text('{}')
        with patch.object(audit, 'REPO_META', cache):
            self.assertEqual(audit.save_metadata({'owner/recovered': [2, '2026-12-20']},
                                                 {'owner/recovered', 'owner/remaining'}, dry_run=False), 1)
        self.assertEqual(json.loads(cache.read_text()), {'owner/recovered': [2, '2026-12-20']})
        saved = json.loads(state.read_text())
        self.assertEqual(saved['cursor'], 'owner/older')
        self.assertEqual(set(saved['retries']), {'owner/remaining'})

    def test_audit_rejects_replacement_metadata_for_generated_archive_source(self):
        name, cve = 'owner/archived', 'CVE-2026-1234'
        source = f'https://github.com/{name}/blob/main/poc.py'
        archive = f'https://web.archive.org/web/20261220000000/{source}'
        entries = [{'cve': cve, 'poc': [archive]}]
        ledger = {'old': {'cve': cve, 'url': source, 'repo': 12,
                          'gone_reason': 'unavailable'}}
        cache = self.index / 'repo_meta.json'
        cache.write_text(json.dumps({name: [1, '2026-12-19']}))
        state = self.index / 'repo_metadata_state.json'
        state.write_text(json.dumps({'retries': {name: {
            'attempts': 1, 'after': '9999-01-01T00:00:00+00:00', 'unverified': True}}}))
        health.record(missing={name})

        def replacement(_client, selected, *, recovery, suppressed, confirmation_deadline, confirmation_state):
            self.assertEqual(selected, [name])
            recovery[name] = {'databaseId': 99, 'isPrivate': False,
                              'visibility': 'PUBLIC', 'isDisabled': False}
            return set(), {name: [990, '2026-12-20']}, set()

        with patch.multiple(audit, CVES=self.cves, REPO_META=cache), \
                patch.object(build_site, 'build_cve_list', return_value=(entries, 1)), \
                patch('releases.load_ledger', return_value=ledger), \
                patch.object(audit, 'load_state', return_value={}), \
                patch.object(audit, 'save_state'), \
                patch.object(audit, 'survey', side_effect=replacement), \
                patch.object(audit, 'prune_entries', return_value=(0, 0, set())), \
                patch.object(audit, 'prune_inventory', return_value=0), \
                patch.object(audit, 'restore_recovered', return_value=0), \
                patch.object(audit, 'prune_unavailable', return_value=(0, 0)), \
                patch.object(audit, 'refresh_kev', return_value=1), \
                patch.object(audit, 'sync_kev_badges', return_value=(0, 0)), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1']):
            self.assertEqual(audit.main(), 1)
        self.assertEqual(json.loads(cache.read_text()), {})
        self.assertIn(name, json.loads(state.read_text())['retries'])
        self.assertTrue(health.unavailable(source))

    def test_audit_rechecks_identity_when_archive_appears_after_survey(self):
        name, cve = 'owner/new-archive', 'CVE-2026-1234'
        source = f'https://github.com/{name}/blob/main/poc.py'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- {source}\n')
        published = [[{'cve': cve, 'poc': [source]}]]
        cache = self.index / 'repo_meta.json'
        cache.write_text(json.dumps({name: [1, '2026-12-19']}))

        def replacement(_client, selected, *, recovery, suppressed, confirmation_deadline, confirmation_state):
            self.assertEqual(selected, [name])
            recovery[name] = {'databaseId': 99, 'isPrivate': False,
                              'visibility': 'PUBLIC', 'isDisabled': False}
            return set(), {name: [99, '2026-12-20']}, set()

        with patch.multiple(audit, CVES=self.cves, REPO_META=cache), \
                patch.object(build_site, 'build_cve_list', side_effect=lambda _: (published[0], 1)), \
                patch('releases.load_ledger', return_value={'old': {
                    'cve': cve, 'url': source, 'repo': 12}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(audit, 'load_state', return_value={}), \
                patch.object(audit, 'save_state'), \
                patch.object(audit, 'survey', side_effect=replacement), \
                patch.object(audit, 'prune_entries', return_value=(0, 0, set())), \
                patch.object(audit, 'prune_inventory', return_value=0), \
                patch.object(audit, 'restore_recovered', side_effect=lambda *args, **kwargs:
                             published.__setitem__(0, [{'cve': cve, 'poc': [archive_url]}])), \
                patch.object(audit, 'prune_unavailable', return_value=(0, 0)), \
                patch.object(audit, 'refresh_kev', return_value=1), \
                patch.object(audit, 'sync_kev_badges', return_value=(0, 0)), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1']):
            self.assertEqual(audit.main(), 0)
        self.assertEqual(json.loads(cache.read_text()), {})
        self.assertTrue(json.loads((self.index / 'repo_metadata_state.json').read_text())['retries'][name]['unverified'])

    def test_audit_retains_generated_archive_metadata_during_inconclusive_check(self):
        name, cve = 'owner/archived', 'CVE-2026-1234'
        source = f'https://github.com/{name}/blob/main/poc.py'
        archive = f'https://web.archive.org/web/20261220000000/{source}'
        cache = self.index / 'repo_meta.json'
        cache.write_text(json.dumps({name: [1, '2026-12-19']}))
        with patch.multiple(audit, CVES=self.cves, REPO_META=cache), \
                patch.object(build_site, 'build_cve_list', return_value=([{
                    'cve': cve, 'poc': [archive]}], 1)), \
                patch('releases.load_ledger', return_value={}), \
                patch.object(audit, 'load_state', return_value={}), \
                patch.object(audit, 'save_state'), \
                patch.object(audit, 'survey', return_value=(set(), {}, set())) as survey, \
                patch.object(audit, 'prune_entries', return_value=(0, 0, set())), \
                patch.object(audit, 'prune_inventory', return_value=0), \
                patch.object(audit, 'restore_recovered', return_value=0), \
                patch.object(audit, 'prune_unavailable', return_value=(0, 0)), \
                patch.object(audit, 'refresh_kev', return_value=1), \
                patch.object(audit, 'sync_kev_badges', return_value=(0, 0)), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1']):
            self.assertEqual(audit.main(), 1)
        self.assertEqual(survey.call_args.args[1], [name])
        self.assertEqual(json.loads(cache.read_text()), {name: [1, '2026-12-19']})

    def test_daily_disabled_repository_evicts_stars_without_hiding_archive_or_resetting_retry(self):
        name, cve = 'old-owner/disabled', 'CVE-2026-1234'
        source = f'https://github.com/{name}'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- {archive_url}\n')
        entries = [{'cve': cve, 'poc': [archive_url]}]
        cache = self.index / 'repo_meta.json'
        cache.write_text(json.dumps({name: [10, '2026-12-19']}))
        state = self.index / 'repo_metadata_state.json'
        state.write_text(json.dumps({'retries': {name: {
            'attempts': 13, 'after': '2000-01-01T00:00:00+00:00', 'unverified': True}}}))
        payload = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        disabled = HTTPError('https://github.com/new-owner/disabled', 451, 'Disabled',
                             {'x-disabled': 'true'}, None)
        with patch.multiple(audit, ROOT=self.root, INDEX=self.index, CVES=self.cves,
                            GITHUB_LIST=self.index / 'github.txt', REFERENCE_LIST=self.index / 'references.txt',
                            REPO_META=cache, STATE_FILE=self.index / 'audit_state.json'), \
                patch.object(build_site, 'build_cve_list', return_value=(entries, 1)), \
                patch('releases.load_ledger', return_value={'old': {
                    'cve': cve, 'url': source, 'repo': 12}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(audit, 'http_json', return_value=payload), \
                patch.object(health.request, 'urlopen', side_effect=disabled) as get, \
                patch.object(audit, 'restore_recovered', return_value=0), \
                patch.object(audit, 'refresh_kev', return_value=1), \
                patch.object(audit, 'sync_kev_badges', return_value=(0, 0)), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1']):
            self.assertEqual(audit.main(), 0)
            first = json.loads(state.read_text())
            interrupted = json.loads(state.read_text())
            interrupted['retries'][name]['unverified'] = True
            state.write_text(json.dumps(interrupted))
            self.assertEqual(audit.main(), 0)
            recovered = json.loads(state.read_text())
            self.assertEqual(audit.main(), 0)
            self.assertEqual(get.call_count, 2)
        self.assertEqual(json.loads(cache.read_text()), {})
        self.assertIn(archive_url, path.read_text())
        self.assertFalse(health.unavailable(archive_url))
        self.assertTrue(health.unavailable(source))
        self.assertEqual(json.loads(state.read_text()), recovered)
        self.assertFalse(first['retries'][name]['unverified'])
        self.assertEqual(first['retries'][name]['attempts'], 14)
        self.assertFalse(recovered['retries'][name]['unverified'])
        self.assertEqual(recovered['retries'][name]['attempts'], 15)

    def test_daily_cache_write_failure_keeps_confirmed_failure_unverified(self):
        name, cve = 'old-owner/disabled', 'CVE-2026-1234'
        source = f'https://github.com/{name}'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        entries = [{'cve': cve, 'poc': [archive_url]}]
        state = self.index / 'repo_metadata_state.json'
        cache = self.index / 'repo_meta.json'
        cache.write_text(json.dumps({name: [10, '2026-12-19']}))
        original = {'retries': {name: {
            'attempts': 13, 'after': '2000-01-01T00:00:00+00:00', 'unverified': True}}}
        state.write_text(json.dumps(original))
        with patch.object(audit, 'collect_repositories', return_value=({}, {name})), \
                patch.object(build_site, 'build_cve_list', return_value=(entries, 1)), \
                patch('releases.load_ledger', return_value={'old': {
                    'cve': cve, 'url': source, 'repo': 12}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(audit, 'REPO_META', cache), \
                patch.object(audit, 'load_state', return_value={}), \
                patch.object(audit, 'survey', return_value=({name}, {}, {name})), \
                patch.object(audit, 'prune_entries', return_value=(0, 0, set())), \
                patch.object(audit, 'prune_inventory', return_value=0), \
                patch.object(audit, 'restore_recovered', return_value=0), \
                patch.object(audit, 'prune_unavailable', return_value=(0, 0)), \
                patch.object(audit, 'save_metadata', side_effect=OSError('cache write failed')), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1']):
            with self.assertRaisesRegex(OSError, 'cache write failed'):
                audit.main()
        checkpoint = json.loads(state.read_text())
        self.assertEqual(checkpoint['retries'][name]['attempts'], 14)
        self.assertTrue(checkpoint['retries'][name]['unverified'])
        self.assertTrue(metadata.unresolved_published_retries(checkpoint['retries'], {name}))
        self.assertEqual(json.loads(cache.read_text()), {})

    def test_unverified_suppression_requires_fresh_public_confirmation(self):
        name, cve = 'owner/disabled', 'CVE-2026-1234'
        source = f'https://github.com/{name}'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- {archive_url}\n')
        health.record(missing={name})
        cache = self.index / 'repo_meta.json'
        cache.write_text(json.dumps({name: [10, '2026-12-19']}))
        state = self.index / 'repo_metadata_state.json'
        state.write_text(json.dumps({'retries': {name: {
            'attempts': 13, 'after': '2026-12-21T00:00:00+00:00', 'unverified': True}}}))
        payload = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        limited = HTTPError(source, 429, 'Limited', {}, None)
        with patch.multiple(audit, ROOT=self.root, INDEX=self.index, CVES=self.cves,
                            GITHUB_LIST=self.index / 'github.txt', REFERENCE_LIST=self.index / 'references.txt',
                            REPO_META=cache, STATE_FILE=self.index / 'audit_state.json'), \
                patch.object(build_site, 'build_cve_list', return_value=([{'cve': cve, 'poc': [archive_url]}], 1)), \
                patch('releases.load_ledger', return_value={'old': {
                    'cve': cve, 'url': source, 'repo': 12}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(audit, 'http_json', return_value=payload), \
                patch.object(health.request, 'urlopen', side_effect=limited) as get, \
                patch.object(audit, 'restore_recovered', return_value=0), \
                patch.object(audit, 'refresh_kev', return_value=1), \
                patch.object(audit, 'sync_kev_badges', return_value=(0, 0)), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1']):
            self.assertEqual(audit.main(), 1)
        get.assert_called_once()
        self.assertTrue(health.unavailable(source))
        self.assertIn(archive_url, path.read_text())
        self.assertEqual(json.loads(cache.read_text()), {})
        self.assertTrue(json.loads(state.read_text())['retries'][name]['unverified'])

    def test_daily_file_failure_exposes_archive_without_replacement_stars(self):
        checked, archived, cve = 'owner/a-checked', 'owner/z-archived', 'CVE-2026-1234'
        source = f'https://github.com/{archived}/blob/main/poc.py'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- {source}\n')
        cache, state = self.index / 'repo_meta.json', self.index / 'repo_metadata_state.json'
        cache.write_text(json.dumps({checked: [1, '2026-12-19'], archived: [99, '2026-12-19']}))

        def build(_blacklist):
            if health.unavailable(source):
                return [{'cve': cve, 'poc': [archive_url]}], 1
            return ([{'cve': cve, 'poc': [source]}], 1) if source in path.read_text() else ([], 1)

        def survey(_client, selected, *, recovery, suppressed, confirmation_deadline, confirmation_state):
            self.assertEqual(selected, [checked])
            return set(), {checked: [2, '2026-12-20']}, set()

        def gone(req, *, timeout):
            self.assertEqual(req.full_url, source)
            raise HTTPError(source, 404, 'Not found', {}, None)

        with patch.multiple(audit, ROOT=self.root, INDEX=self.index, CVES=self.cves,
                            GITHUB_LIST=self.index / 'github.txt', REFERENCE_LIST=self.index / 'references.txt',
                            REPO_META=cache, STATE_FILE=self.index / 'audit_state.json'), \
                patch.object(audit, 'collect_repositories', return_value=({}, {checked, archived})), \
                patch.object(build_site, 'build_cve_list', side_effect=build), \
                patch('releases.load_ledger', return_value={'old': {
                    'cve': cve, 'url': source, 'repo': 12}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(audit, 'survey', side_effect=survey), \
                patch.object(audit, 'prune_entries', return_value=(0, 0, set())), \
                patch.object(audit, 'restore_recovered', return_value=0), \
                patch.object(audit, 'refresh_kev', return_value=1), \
                patch.object(audit, 'sync_kev_badges', return_value=(0, 0)), \
                patch.object(health.request, 'urlopen', side_effect=gone) as get, \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1', '--references', '-1']):
            self.assertEqual(audit.main(), 0)
            get.assert_called_once()
            self.assertEqual(build(None)[0][0]['poc'], [archive_url])
        self.assertEqual(json.loads(cache.read_text()), {checked: [2, '2026-12-20']})
        self.assertNotIn(source, path.read_text())
        self.assertTrue(json.loads(state.read_text())['retries'][archived]['unverified'])

    def test_daily_dead_file_keeps_stars_for_surviving_repository_link(self):
        checked, target, cve = 'owner/a-checked', 'owner/z-target', 'CVE-2026-1234'
        repository = f'https://github.com/{target}'
        source = f'{repository}/blob/main/old-poc.py'
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- {repository}\n- {source}\n')
        cache = self.index / 'repo_meta.json'
        cache.write_text(json.dumps({checked: [1, '2026-12-19'], target: [99, '2026-12-19']}))

        def build(_blacklist):
            links = [repository]
            if source in path.read_text() and not health.unavailable(source):
                links.append(source)
            return [{'cve': cve, 'poc': links}], 1

        def survey(_client, selected, *, recovery, suppressed, confirmation_deadline, confirmation_state):
            self.assertEqual(selected, [checked])
            return set(), {checked: [2, '2026-12-20']}, set()

        def gone(req, *, timeout):
            raise HTTPError(req.full_url, 404, 'Not found', {}, None)

        with patch.multiple(audit, ROOT=self.root, INDEX=self.index, CVES=self.cves,
                            GITHUB_LIST=self.index / 'github.txt', REFERENCE_LIST=self.index / 'references.txt',
                            REPO_META=cache, STATE_FILE=self.index / 'audit_state.json'), \
                patch.object(audit, 'collect_repositories', return_value=({}, {checked, target})), \
                patch.object(build_site, 'build_cve_list', side_effect=build), \
                patch('releases.load_ledger', return_value={}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(audit, 'survey', side_effect=survey), \
                patch.object(audit, 'prune_entries', return_value=(0, 0, set())), \
                patch.object(audit, 'restore_recovered', return_value=0), \
                patch.object(audit, 'refresh_kev', return_value=1), \
                patch.object(audit, 'sync_kev_badges', return_value=(0, 0)), \
                patch.object(health.request, 'urlopen', side_effect=gone) as get, \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1', '--references', '-1']):
            self.assertEqual(audit.main(), 0)
            get.assert_called_once()
        self.assertEqual(json.loads(cache.read_text()), {
            checked: [2, '2026-12-20'], target: [99, '2026-12-19']})
        self.assertIn(repository, path.read_text())
        self.assertNotIn(source, path.read_text())

    def test_daily_unknown_id_preserves_prior_stars_for_unchanged_archive(self):
        name, cve = 'owner/archived', 'CVE-2026-1234'
        source = f'https://github.com/{name}/blob/main/poc.py'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- {archive_url}\n')
        cache = self.index / 'repo_meta.json'
        prior = {name: [1, '2026-12-19']}
        cache.write_text(json.dumps(prior))

        def inconclusive(_client, selected, *, recovery, suppressed, confirmation_deadline, confirmation_state):
            self.assertEqual(selected, [name])
            recovery[name] = {'databaseId': None}
            return set(), {name: [99, '2026-12-20']}, set()

        with patch.multiple(audit, ROOT=self.root, INDEX=self.index, CVES=self.cves,
                            GITHUB_LIST=self.index / 'github.txt', REFERENCE_LIST=self.index / 'references.txt',
                            REPO_META=cache, STATE_FILE=self.index / 'audit_state.json'), \
                patch.object(build_site, 'build_cve_list', return_value=([{
                    'cve': cve, 'poc': [archive_url]}], 1)), \
                patch('releases.load_ledger', return_value={'old': {
                    'cve': cve, 'url': source, 'repo': 12}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(audit, 'survey', side_effect=inconclusive), \
                patch.object(audit, 'restore_recovered', return_value=0), \
                patch.object(audit, 'refresh_kev', return_value=1), \
                patch.object(audit, 'sync_kev_badges', return_value=(0, 0)), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1']):
            self.assertEqual(audit.main(), 1)
        self.assertEqual(json.loads(cache.read_text()), prior)
        self.assertIn(archive_url, path.read_text())
        self.assertTrue(json.loads((self.index / 'repo_metadata_state.json').read_text())['retries'][name]['unverified'])

    def test_recovered_snapshot_changes_existing_archive_identity_safely(self):
        checked, archived = 'owner/a-checked', 'owner/z-archived'
        source_a = f'https://github.com/{archived}/blob/main/first.py'
        source_b = f'https://github.com/{archived}/blob/main/second.py'
        archive_a = f'https://web.archive.org/web/20261220000000/{source_a}'
        archive_b = f'https://web.archive.org/web/20261220000000/{source_b}'
        cve_a, cve_b = 'CVE-2026-1234', 'CVE-2026-5678'
        for fail_final in (False, True):
            with self.subTest(fail_final=fail_final), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                index, cves = root / 'index', root / 'cves'
                index.mkdir()
                (cves / '2026').mkdir(parents=True)
                (cves / f'2026/{cve_a}.md').write_text(f'#### Github\n- {archive_a}\n')
                (cves / f'2026/{cve_b}.md').write_text(f'#### Github\n- {archive_b}\n')
                cache, state = index / 'repo_meta.json', index / 'repo_metadata_state.json'
                cache.write_text(json.dumps({checked: [1, '2026-12-19'], archived: [99, '2026-12-19']}))
                (index / 'audit_state.json').write_text(json.dumps({'reference_cursor': archive_a}))

                def build(_blacklist):
                    entries = [{'cve': cve_a, 'poc': [archive_a]}]
                    if not health.unavailable(archive_b):
                        entries.append({'cve': cve_b, 'poc': [archive_b]})
                    return entries, 2

                def survey(_client, selected, *, recovery, suppressed, confirmation_deadline, confirmation_state):
                    self.assertEqual(selected, [checked])
                    return set(), {checked: [2, '2026-12-20']}, set()

                response = MagicMock()
                response.__enter__.return_value = response
                response.status = 200
                response.geturl.return_value = archive_b
                response.read.return_value = b'x'
                with patch.object(health, 'STATE', index / 'link_health.json'), \
                        patch.multiple(audit, ROOT=root, INDEX=index, CVES=cves,
                                       GITHUB_LIST=index / 'github.txt',
                                       REFERENCE_LIST=index / 'references.txt', REPO_META=cache,
                                       STATE_FILE=index / 'audit_state.json'), \
                        patch.multiple(metadata, METADATA=cache, STATE=state), \
                        patch.object(build_site, 'build_cve_list', side_effect=build), \
                        patch('releases.load_ledger', return_value={
                            'first': {'cve': cve_a, 'url': source_a, 'repo': 99},
                            'second': {'cve': cve_b, 'url': source_b, 'repo': 12}}), \
                        patch('archive_pocs.load_records', return_value={}), \
                        patch.object(audit, 'collect_repositories', return_value=({}, {checked, archived})), \
                        patch.object(audit, 'survey', side_effect=survey), \
                        patch.object(audit, 'prune_entries', return_value=(0, 0, set())), \
                        patch.object(audit, 'restore_recovered', return_value=0), \
                        patch.object(audit, 'refresh_kev', return_value=1), \
                        patch.object(audit, 'sync_kev_badges', return_value=(0, 0)), \
                        patch.object(health.request, 'urlopen', return_value=response) as get, \
                        patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                        patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1', '--references', '1']):
                    health.load.cache_clear()
                    health.record(dead_urls={archive_b})
                    if fail_final:
                        with patch.object(audit, 'save_metadata', side_effect=OSError('final cache write failed')):
                            with self.assertRaisesRegex(OSError, 'final cache write failed'):
                                audit.main()
                    else:
                        self.assertEqual(audit.main(), 0)
                    get.assert_called_once()
                    self.assertFalse(health.unavailable(archive_b))
                    self.assertEqual(json.loads(cache.read_text()), {
                        checked: [1, '2026-12-19'] if fail_final else [2, '2026-12-20']})
                    self.assertTrue(json.loads(state.read_text())['retries'][archived]['unverified'])
                    self.assertEqual(len(build(None)[0]), 2)
                health.load.cache_clear()

    def test_first_daily_confirmation_checkpoints_before_cache_eviction(self):
        name, cve = 'owner/disabled', 'CVE-2026-1234'
        source = f'https://github.com/{name}'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- {archive_url}\n')
        cache = self.index / 'repo_meta.json'
        original = {name: [10, '2026-12-19']}
        cache.write_text(json.dumps(original))
        state = self.index / 'repo_metadata_state.json'
        payload = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        disabled = HTTPError(source, 451, 'Disabled', {'x-disabled': 'true'}, None)
        real_save = metadata.save

        def fail_cache(path, value):
            if path == cache:
                raise OSError('cache write failed')
            real_save(path, value)

        with patch.multiple(audit, ROOT=self.root, INDEX=self.index, CVES=self.cves,
                            GITHUB_LIST=self.index / 'github.txt', REFERENCE_LIST=self.index / 'references.txt',
                            REPO_META=cache, STATE_FILE=self.index / 'audit_state.json'), \
                patch.object(build_site, 'build_cve_list', return_value=([{'cve': cve, 'poc': [archive_url]}], 1)), \
                patch('releases.load_ledger', return_value={'old': {
                    'cve': cve, 'url': source, 'repo': 12}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(audit, 'http_json', return_value=payload), \
                patch.object(health.request, 'urlopen', side_effect=disabled), \
                patch.object(metadata, 'save', side_effect=fail_cache), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1']):
            with self.assertRaisesRegex(OSError, 'cache write failed'):
                audit.main()
        self.assertEqual(json.loads(cache.read_text()), original)
        self.assertFalse(health.unavailable(source))
        self.assertIn(archive_url, path.read_text())
        checkpoint = json.loads(state.read_text())['retries'][name]
        self.assertTrue(checkpoint['unverified'])
        self.assertEqual(checkpoint['attempts'], 1)

    def test_audit_metadata_cache_read_failure_preserves_existing_bytes(self):
        cache = self.index / 'repo_meta.json'
        cache.write_text('{bad json')
        with patch.object(audit, 'REPO_META', cache), self.assertRaises(json.JSONDecodeError):
            audit.save_metadata({'owner/live': [1, '2026-12-20']}, {'owner/live'}, dry_run=False)
        self.assertEqual(cache.read_text(), '{bad json')
        cache.write_text('{"owner/other":[2,"2026-12-19"]}')
        with patch.object(audit, 'REPO_META', cache), \
                patch.object(Path, 'read_text', side_effect=PermissionError('read blocked')), \
                self.assertRaisesRegex(PermissionError, 'read blocked'):
            audit.save_metadata({'owner/live': [1, '2026-12-20']},
                                {'owner/live', 'owner/other'}, dry_run=False)
        self.assertEqual(json.loads(cache.read_text()), {'owner/other': [2, '2026-12-19']})
        invalid = '{"owner/other":[null,"2026-12-19"]}'
        cache.write_text(invalid)
        with patch.object(audit, 'REPO_META', cache), self.assertRaisesRegex(ValueError, 'Invalid repository metadata'):
            audit.save_metadata({'owner/live': [1, '2026-12-20']},
                                {'owner/live', 'owner/other'}, dry_run=False)
        self.assertEqual(cache.read_text(), invalid)
        with patch.object(audit, 'REPO_META', cache), \
                patch.object(audit, 'collect_repositories', return_value=({}, set())), \
                patch('releases.load_ledger', side_effect=AssertionError('audit passed invalid cache')) as ledger, \
                patch.object(sys, 'argv', ['audit_poc_links', '--limit', '1']), \
                self.assertRaisesRegex(ValueError, 'Invalid repository metadata'):
            audit.main()
        ledger.assert_not_called()
        self.assertEqual(cache.read_text(), invalid)
        self.assertFalse((self.index / 'repo_metadata_state.json').exists())

    def test_repository_failures_cover_aliases_children_and_raw_files(self):
        health.record(missing={'owner/gone'})
        for url in ('https://github.com/Owner/Gone', 'https://www.github.com/Owner/Gone.git/',
                    'https://github.com/Owner/Gone/blob/main/poc.py',
                    'https://raw.githubusercontent.com/Owner/Gone/main/poc.py',
                    'https://github.com/Owner/Gone/security/advisories/GHSA-abcd'):
            self.assertTrue(health.unavailable(url), url)
        self.assertFalse(health.unavailable('https://github.com/owner/working'))
        self.assertFalse(health.unavailable('https://github.com/owner/gone-v2'))
        self.assertFalse(health.unavailable('https://notgithub.com/owner/gone'))

    def test_artifact_failure_never_hides_siblings_or_discards_case_and_query(self):
        url = 'https://github.com/Owner/Repo/blob/main/PoC.py?raw=1'
        health.record(dead_urls={url})
        self.assertTrue(health.unavailable(url + '#L10'))
        self.assertFalse(health.unavailable(url.replace('PoC.py', 'poc.py')))
        self.assertFalse(health.unavailable(url.replace('?raw=1', '?raw=2')))
        self.assertFalse(health.unavailable('https://github.com/Owner/Repo'))
        health.record(missing={'owner/repo'})
        health.record(healthy={'owner/repo'})
        self.assertTrue(health.unavailable(url))
        health.record(live_urls={url})
        self.assertFalse(health.unavailable(url))

    def test_repository_keys_are_normalized_without_recording_empty_identities(self):
        health.record(missing={'Owner/Gone.git', '', 'topics/security', 'owner/.git', 'owner//poc'})
        self.assertEqual(set(health.load()['repositories']), {'owner/gone'})
        for url in ('https://example.com/poc', 'https://gist.github.com/owner/123',
                    'https://github.com/topics/security'):
            self.assertFalse(health.unavailable(url), url)
        health.record(healthy={'OWNER/GONE.git'})
        self.assertEqual(health.load()['repositories'], {})

    def test_invalid_repository_state_is_rejected_before_survey_or_publication(self):
        for key in ('', 'owner', 'topics/security', 'owner/.git'):
            with self.subTest(key=key):
                self.state.write_text(json.dumps({'repositories': {key: '2026-10-22'}, 'urls': {}}))
                health.load.cache_clear()
                with self.assertRaises(ValueError):
                    health.load()

    def test_transient_http_and_network_errors_are_not_evidence_of_deletion(self):
        url = 'https://example.com/poc'
        failures = [HTTPError(url, code, 'Unavailable', {}, None)
                    for code in (401, 403, 405, 416, 429, 500, 502, 503)]
        failures += [URLError('temporary DNS failure'), TimeoutError('timeout')]
        for failure in failures:
            with self.subTest(failure=str(failure)), patch.object(health.request, 'urlopen', side_effect=failure):
                self.assertEqual(health.survey_urls([url]), (set(), set()))

    def test_only_githubs_disabled_responses_confirm_unavailability(self):
        original = 'https://github.com/old-owner/disabled'
        final = 'https://github.com/new-owner/disabled'
        cases = [
            (original, final, 451, {'x-disabled': 'true'}, False),
            (original, final, 451, {'x-disabled': ' false '}, None),
            (original, final, 451, {}, None),
            (original, 'https://notgithub.com/new-owner/disabled', 451, {'x-disabled': 'true'}, None),
            (original, 'https://[broken', 451, {'x-disabled': 'true'}, None),
            ('https://example.org/poc', final, 451, {'x-disabled': 'true'}, None),
            ('https://example.org/poc', 'https://example.org/poc', 451, {'x-disabled': 'true'}, None),
            (original, final, 401, {'x-disabled': 'true'}, None),
            (original, final, 403, {'x-disabled': 'true'}, False),
            (original, final, 403, {}, None),
            (original, final, 429, {'x-disabled': 'true'}, None),
            (original, final, 503, {'x-disabled': 'true'}, None),
            (original, final, 404, {}, False),
            (original, final, 410, {}, False),
            (original, 'https://notgithub.com/new-owner/disabled', 404, {}, None),
        ]
        for requested, destination, status, headers, expected in cases:
            failure = HTTPError(destination, status, 'Unavailable', headers, None)
            with self.subTest(requested=requested, destination=destination, status=status,
                              headers=headers), patch.object(health.request, 'urlopen', side_effect=failure):
                self.assertIs(health.check_url(requested), expected)

        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.read.return_value = b'x'
        for requested, destination, headers, expected in (
            (original, final, {'x-disabled': 'true'}, False),
            (original, final, {}, True),
            (original, 'https://github.com/topics/security', {'x-disabled': 'true'}, None),
            (original, 'https://www.github.com/login', {'x-disabled': 'true'}, None),
            ('https://github.com/owner/poc/blob/main/poc.py',
             'https://www.github.com/login/device', {}, None),
            ('https://github.com/topics/security', 'https://github.com/topics/security',
             {'x-disabled': 'true'}, True),
            (original, 'https://example.org/disabled', {'x-disabled': 'true'}, None),
            ('https://github.com/owner/poc/blob/main/poc.py',
             'https://raw.githubusercontent.com/owner/poc/main/poc.py', {}, True),
        ):
            response.geturl.return_value = destination
            response.headers = headers
            with self.subTest(requested=requested, destination=destination, headers=headers), \
                    patch.object(health.request, 'urlopen', return_value=response):
                self.assertIs(health.check_url(requested), expected)

    def test_public_url_survey_stops_before_a_partly_spent_deadline(self):
        urls = ['https://github.com/owner/first', 'https://github.com/owner/second']
        clock = {'now': 0}
        attempted = []

        def check(_url, _timeout):
            clock['now'] = 35
            return False

        with patch.object(health.time, 'time', side_effect=lambda: clock['now']), \
                patch.object(health, 'check_url', side_effect=check) as check_url:
            self.assertEqual(health.survey_urls(urls, workers=1, timeout=1,
                                                deadline=100, attempted=attempted), ({urls[0]}, set()))
        self.assertEqual(attempted, [urls[0]])
        check_url.assert_called_once_with(urls[0], 1)

    def test_api_not_found_without_public_404_does_not_prune(self):
        for kind in ('NOT_FOUND', 'FORBIDDEN'):
            payload = {'data': {'r0': None}, 'errors': [{'type': kind, 'path': ['r0']}]}
            for public_result in (False, True, None):
                with self.subTest(kind=kind, public_result=public_result), \
                        patch.object(audit, 'http_json', return_value=payload), \
                        patch.object(health, 'check_url', return_value=public_result):
                    expected = ({'owner/poc'}, {}, {'owner/poc'}) if public_result is False else (set(), {}, set())
                    self.assertEqual(audit.survey(update_cves.GitHubClient('test'), ['owner/poc']), expected)

        payload = {'data': {'r0': None}, 'errors': [{'type': 'FORBIDDEN', 'path': ['r0', 'root']}]}
        with patch.object(audit, 'http_json', return_value=payload), \
                patch.object(health, 'check_url', return_value=False) as check:
            self.assertEqual(audit.survey(update_cves.GitHubClient('test'), ['owner/poc']), (set(), {}, set()))
        check.assert_not_called()

    def test_hourly_alias_forbidden_needs_public_confirmation(self):
        name, url = 'owner/blocked', 'https://github.com/owner/blocked'
        entries = [{'poc': [url]}]
        payload = {'data': {'r0': None}, 'errors': [{'type': 'FORBIDDEN', 'path': ['r0']}]}
        for public_result in (False, None):
            with self.subTest(public_result=public_result), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cache, state = root / 'metadata.json', root / 'state.json'
                cache.write_text(json.dumps({name: [10, '2026-12-19']}))
                with patch.multiple(metadata, METADATA=cache, STATE=state), \
                        patch.object(health, 'STATE', root / 'health.json'), \
                        patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                       build_trending=lambda _: [], build_landed=lambda *args: []), \
                        patch.object(metadata, 'http_json', return_value=payload), \
                        patch.object(health, 'check_url', return_value=public_result), \
                        patch.object(audit, 'prune_unavailable'), \
                        patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                        patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '0', '--references', '0']):
                    health.load.cache_clear()
                    self.assertEqual(metadata.main(), int(public_result is not False))
                    self.assertEqual(health.unavailable(url), public_result is False)
                    self.assertEqual(json.loads(cache.read_text()) == {}, public_result is False)
                    self.assertEqual(json.loads(state.read_text())['retries'][name]['unverified'],
                                     public_result is not False)
                health.load.cache_clear()

    def test_public_disabled_graphql_object_needs_public_confirmation(self):
        name = 'owner/disabled'
        repo = {'nameWithOwner': name, 'databaseId': 12, 'isDisabled': True,
                'isPrivate': False, 'visibility': 'PUBLIC', 'stargazerCount': 10,
                'pushedAt': '2026-12-20T00:00:00Z'}
        payload = {'data': {'r0': repo}}

        def hourly_response(_url, *, data, **_kwargs):
            self.assertIn('isDisabled', data['query'])
            return payload

        with patch.object(metadata, 'http_json', side_effect=hourly_response):
            self.assertEqual(metadata.survey([name], update_cves.GitHubClient('test')),
                             ({}, {name}, set(), set()))
        for public_result in (False, None):
            with self.subTest(public_result=public_result), \
                    patch.object(audit, 'http_json', return_value=payload), \
                    patch.object(health, 'check_url', return_value=public_result):
                missing, readings, unavailable = audit.survey(update_cves.GitHubClient('test'), [name])
                expected = {name} if public_result is False else set()
                self.assertEqual((missing, readings, unavailable), (expected, {}, expected))

    def test_suppressed_repository_stays_unavailable_without_another_get(self):
        health.record(missing={'owner/gone'})
        payload = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        with patch.object(audit, 'http_json', return_value=payload), \
                patch.object(health, 'check_url') as check:
            result = audit.survey(update_cves.GitHubClient('test'), ['owner/gone'],
                                  suppressed=set(health.load()['repositories']))
        self.assertEqual(result, ({'owner/gone'}, {}, {'owner/gone'}))
        check.assert_not_called()

    def test_new_repository_still_needs_public_404_before_removal(self):
        payload = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        with patch.object(audit, 'http_json', return_value=payload), \
                patch.object(health, 'check_url', return_value=None) as check:
            self.assertEqual(audit.survey(update_cves.GitHubClient('test'), ['owner/new'],
                                          suppressed={'owner/gone'}), (set(), {}, set()))
        check.assert_called_once_with('https://github.com/owner/new', 8)

    def test_suppressed_repository_restores_when_graphql_finds_it_public(self):
        health.record(missing={'owner/restored'})
        repo = {'nameWithOwner': 'owner/restored', 'isPrivate': False,
                'visibility': 'PUBLIC', 'isDisabled': False, 'stargazerCount': 3,
                'pushedAt': '2026-12-08T00:00:00Z'}
        recovery = {'owner/restored': None}
        with patch.object(audit, 'http_json', return_value={'data': {'r0': repo}}), \
                patch.object(health, 'check_url') as check:
            missing, metadata, unavailable = audit.survey(
                update_cves.GitHubClient('test'), ['owner/restored'],
                recovery=recovery, suppressed=set(health.load()['repositories']))
        self.assertEqual((missing, metadata, unavailable),
                         (set(), {'owner/restored': [3, '2026-12-08']}, set()))
        self.assertEqual(recovery['owner/restored'], repo)
        check.assert_not_called()
        health.record(missing=unavailable, healthy=metadata)
        self.assertFalse(health.unavailable('https://github.com/owner/restored'))

    def test_private_repository_visible_to_token_cannot_clear_suppression(self):
        health.record(missing={'owner/private'})
        payload = {'data': {'r0': {'isPrivate': True, 'visibility': 'PRIVATE',
                                  'stargazerCount': 100, 'pushedAt': '2026-10-22T00:00:00Z'}}}
        with patch.object(audit, 'http_json', return_value=payload), \
                patch.object(health, 'check_url', return_value=False):
            missing, readings, unavailable = audit.survey(update_cves.GitHubClient('test'), ['owner/private'])
        self.assertEqual((missing, readings, unavailable), ({'owner/private'}, {}, {'owner/private'}))
        health.record(missing=unavailable, healthy=readings)
        self.assertTrue(health.unavailable('https://github.com/owner/private'))
        with patch.object(audit, 'http_json', return_value=payload), \
                patch.object(health, 'check_url') as check:
            self.assertEqual(audit.survey(update_cves.GitHubClient('test'), ['owner/private'],
                             suppressed=set(health.load()['repositories'])),
                             ({'owner/private'}, {}, {'owner/private'}))
        check.assert_not_called()

    def test_an_audit_is_red_only_when_no_repository_answered(self):
        names = {'owner/one', 'owner/two'}
        for answered, code in (({'owner/one': [1, '2026-12-20']}, 0), ({}, 1)):
            with self.subTest(answered=answered), ExitStack() as stack:
                for target, name, value in (
                        (audit, 'collect_repositories', ({name: [] for name in names}, names)),
                        (build_site, 'build_cve_list', ([], 0)), (audit, 'load_state', {}), (audit, 'save_state', None),
                        (audit, 'survey', (set(), dict(answered), set())), (audit, 'prune_entries', (0, 0, set())),
                        (audit, 'prune_inventory', 0), (audit, 'save_metadata', 0), (audit, 'restore_recovered', 0),
                        (audit, 'prune_unavailable', (0, 0)), (audit, 'refresh_kev', 1), (audit, 'sync_kev_badges', (0, 0))):
                    stack.enter_context(patch.object(target, name, return_value=value))
                stack.enter_context(patch('releases.load_ledger', return_value={}))
                stack.enter_context(patch.dict('os.environ', {'GITHUB_TOKEN': 'test'}))
                stack.enter_context(patch.object(sys, 'argv', ['audit_poc_links.py', '--dry-run']))
                output = stack.enter_context(patch('sys.stdout', new_callable=io.StringIO))
                self.assertEqual(audit.main(), code)
                self.assertIn(f'::warning::{2 - len(answered)} of 2 repositories gave no answer', output.getvalue())

    def test_audit_main_wires_suppression_without_hiding_new_failures(self):
        payload = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        with ExitStack() as stack:
            stack.enter_context(patch.dict('os.environ', {'GITHUB_TOKEN': 'test'}))
            stack.enter_context(patch.object(audit, 'collect_repositories',
                               return_value=({'owner/new': []}, {'owner/new'})))
            stack.enter_context(patch.object(build_site, 'build_cve_list', return_value=([], 0)))
            stack.enter_context(patch.object(audit, 'load_state', return_value={}))
            stack.enter_context(patch('releases.load_ledger', return_value={}))
            stack.enter_context(patch.object(audit, 'http_json', return_value=payload))
            stack.enter_context(patch.object(audit, 'prune_entries', return_value=(0, 0, set())))
            stack.enter_context(patch.object(audit, 'prune_inventory', return_value=0))
            stack.enter_context(patch.object(audit, 'save_metadata', return_value=0))
            stack.enter_context(patch.object(audit, 'restore_recovered', return_value=0))
            stack.enter_context(patch.object(audit, 'prune_unavailable', return_value=(0, 0)))
            refresh = stack.enter_context(patch.object(audit, 'refresh_kev', return_value=1))
            badges = stack.enter_context(patch.object(audit, 'sync_kev_badges', return_value=(0, 0)))
            stack.enter_context(patch.object(sys, 'argv', ['audit_poc_links.py', '--dry-run']))
            check = stack.enter_context(patch.object(health, 'check_url', return_value=None))
            self.assertEqual(audit.main(), 1)
            check.assert_called_once_with('https://github.com/owner/new', 8)
            health.record(missing={'owner/new'})
            (self.index / 'repo_metadata_state.json').write_text(json.dumps({'retries': {
                'owner/new': {'attempts': 1, 'after': '2026-12-20T00:00:00+00:00',
                              'unverified': False}}}))
            check.reset_mock()
            self.assertEqual(audit.main(), 0)
            check.assert_not_called()
            # A failed download still leaves the last good catalogue for badge updates.
            refresh.return_value = None
            badges.reset_mock()
            self.assertEqual(audit.main(), 1)
            badges.assert_called_once_with(dry_run=True)

    def test_invalid_urls_are_inconclusive_without_a_network_request(self):
        with patch.object(health.request, 'urlopen') as fetch:
            for url in ('https://[broken', 'file:///tmp/poc', '', 'https://'):
                self.assertIsNone(health.check_url(url))
            fetch.assert_not_called()

    def test_redirect_response_without_http_status_is_inconclusive(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = None
        with patch.object(health.request, 'urlopen', return_value=response):
            self.assertEqual(health.survey_urls(['https://example.com/ftp-redirect']), (set(), set()))

    def test_redirects_follow_the_destination_without_losing_the_original_identity(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/renamed':
                    self.send_response(302)
                    self.send_header('Location', '/live')
                else:
                    self.send_response(200 if self.path == '/live' else 404)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f'http://127.0.0.1:{server.server_port}'
            self.assertEqual(health.survey_urls([base+'/renamed', base+'/gone']),
                             ({base+'/gone'}, {base+'/renamed'}))
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_publication_hides_dead_links_in_all_fields_but_preserves_cve_enrichment(self):
        dead = 'https://github.com/owner/gone'
        live = 'https://github.com/owner/live'
        health.record(missing={'owner/gone'})
        text = '### Description\nExample vulnerability\n\n### POC\n'
        for header in audit.SECTION_EMPTY:
            text += f'\n{header}\n- {dead}\n- {live}-{header.split()[-1]}/blob/main/poc.py\n'
        cve = 'CVE-2026-1234'
        (self.cves / f'2026/{cve}.md').write_text(text)
        stored = {cve: {'cvss': {'v3': [9.8, 'CRITICAL']}, 'advisories': [
            [dead, ['Exploit']], ['https://vendor.example/advisory', ['Vendor Advisory']]]}}
        with patch("archive_pocs.load_records", return_value={}), patch.multiple(build_site, CVES=self.cves, load_dates=lambda: {},
                            load_metadata=lambda: stored, load_verified_references=lambda: set()):
            entries, total = build_site.build_cve_list(set())
            enriched = build_site.build_metadata(entries)
        self.assertEqual((len(entries), total), (1, 1))
        for field in ['poc', *(f for _, f in build_site.CURATED)]:
            self.assertTrue(entries[0][field])
            self.assertTrue(all(url.startswith(live) for url in entries[0][field]))
        self.assertEqual(enriched[cve]['cvss'], stored[cve]['cvss'])
        self.assertEqual(enriched[cve]['advisories'], [['https://vendor.example/advisory', ['Vendor Advisory']]])

    def test_all_sources_prune_and_stale_imports_cannot_republish(self):
        dead_repo = 'https://github.com/owner/gone'
        dead_file = 'https://github.com/owner/collection/blob/main/removed.py'
        live_file = 'https://github.com/owner/collection/blob/main/live.py'
        health.record(missing={'owner/gone'}, dead_urls={dead_file})
        text = '### Description\nExample\n\n### POC\n'
        for header in audit.SECTION_EMPTY:
            text += f'\n{header}\n- {dead_repo}\n- {dead_file}\n- {live_file}\n'
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(text)
        for name in ('github.txt', 'references.txt', 'reference_pocs.txt'):
            (self.index / name).write_text(f'CVE-2026-1234 - {dead_repo}\nCVE-2026-1234 - {live_file}\n')
        (self.index / 'trending.json').write_text(json.dumps([{'url': dead_repo}, {'url': live_file}]))
        readme = self.root / 'README.md'
        readme.write_text(f'| [dead]({dead_repo}) |\n| [live]({live_file}) |\n')
        with patch.multiple(audit, ROOT=self.root, CVES=self.cves, INDEX=self.index,
                            GITHUB_LIST=self.index/'github.txt', REFERENCE_LIST=self.index/'references.txt'):
            self.assertEqual(audit.prune_unavailable(dry_run=True), (1, 14))
            self.assertEqual(path.read_text(), text)
            self.assertEqual(audit.prune_unavailable(), (1, 14))
        for header in audit.SECTION_EMPTY:
            self.assertEqual(update_cves.section_links(path.read_text(), header), [live_file])
            restored, _ = update_cves.replace_section(path.read_text(), header, [dead_file, live_file], 'No PoCs')
            self.assertNotIn(dead_file, restored)
        for name in ('github.txt', 'references.txt', 'reference_pocs.txt', 'trending.json'):
            self.assertNotIn(dead_repo, (self.index / name).read_text())
        self.assertNotIn(dead_repo, readme.read_text())
        self.assertEqual(build_site.collect_links(text), [live_file])
        with patch.object(build_site, 'TRENDING_INPUT', self.index/'trending.json'):
            self.assertEqual([r['url'] for r in build_site.build_trending(set())], [live_file])

    def test_exact_url_scope_includes_curated_and_github_files(self):
        path = self.cves / '2026/CVE-2026-1234.md'
        root = 'https://github.com/owner/collection'
        text = f'#### Github\n- {root}\n- {root}/blob/main/poc.py\n'
        text += f'#### Collections\n- {root}/blob/main/another.py\n'
        path.write_text(text)
        with patch.object(audit, 'CVES', self.cves):
            self.assertEqual(set(audit.collect_references()),
                             {root+'/blob/main/poc.py', root+'/blob/main/another.py'})

    def recovery_context(self, *, metadata=None, blacklist=(), excluded=(), sources=(), managed=(), verified=()):
        stack = ExitStack()
        stack.enter_context(patch.multiple(audit, ROOT=self.root, CVES=self.cves, INDEX=self.index,
                                          GITHUB_LIST=self.index/'github.txt', REFERENCE_LIST=self.index/'references.txt',
                                          load_blacklist=lambda: set(blacklist)))
        stack.enter_context(patch.multiple(build_site, load_metadata=lambda: metadata or {},
                                          load_reference_exclusions=lambda: set(excluded),
                                          load_source_exclusions=lambda: set(sources),
                                          load_managed_references=lambda: set(managed),
                                          load_verified_references=lambda: set(verified)))
        stack.enter_context(patch.object(update_cves, 'load_record_state', return_value={}))
        return stack

    def test_recovered_links_restore_from_release_history_with_exact_file_checks(self):
        cve, name = 'CVE-2026-1234', 'owner/cve-2026-1234'
        root = 'https://github.com/' + name
        file, reference = root + '/blob/main/other.py', 'https://example.org/exploit.py'
        path = self.cves / f'2026/{cve}.md'
        path.write_text(f'### Description\nExample\n\n### POC\n\n#### Github\n- {root}\n'
                        f'\n#### Collections\n- {file}\n\n#### Reference\n- {reference}\n')
        repo = {'nameWithOwner': name, 'databaseId': 123, 'isPrivate': False, 'visibility': 'PUBLIC', 'isDisabled': False,
                'root': {'entries': [{'name': 'exploit.py', 'type': 'blob'}]}}
        ledger = {str(i): {'cve': cve, 'url': url, 'gone_reason': 'unavailable', **extra}
                  for i, (url, extra) in enumerate([(root, {'repo': 123, 'field': 'poc'}),
                                                    (file, {'repo': 123, 'field': 'collections'}),
                                                    (reference, {'field': 'poc'})])}
        health.record(missing={name}, dead_urls={file, reference})
        with self.recovery_context():
            audit.prune_unavailable()
            self.assertNotIn(root, path.read_text())
            health.record(healthy={name}, live_urls={reference})
            before = path.read_bytes()
            self.assertEqual(audit.restore_recovered(ledger, {name: repo}, {reference}, dry_run=True), 2)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(audit.restore_recovered(ledger, {name: repo}, {reference}), 2)
            self.assertEqual(update_cves.section_links(path.read_text(), '#### Github'), [root])
            self.assertEqual(update_cves.section_links(path.read_text(), '#### Collections'), [])
            health.record(live_urls={file})
            self.assertEqual(audit.restore_recovered(ledger, {name: repo}, {file, reference}), 1)
            self.assertEqual(update_cves.section_links(path.read_text(), '#### Collections'), [file])
            self.assertEqual(audit.restore_recovered(ledger, {name: repo}, {file, reference}), 0)
        self.assertEqual((self.index/'github.txt').read_text(), f'{cve} - {root}\n')
        self.assertEqual((self.index/'reference_pocs.txt').read_text(), f'{cve} - {reference}\n')

    def test_scoped_source_exclusion_requires_surveyed_head_for_recovery(self):
        cve, name = 'CVE-2026-1234', 'owner/cve-2026-1234'
        url = 'https://github.com/' + name
        path = self.cves / f'2026/{cve}.md'
        empty = '### POC\n\n#### Github\nNo PoCs found on GitHub currently.\n'
        registry = self.root / 'reviews.json'
        registry.write_text(json.dumps({'version': 1, 'reviews': [], 'exclusions': [
            {'cve': cve, 'repository': name, 'revision': 'a' * 40,
             'revision_scoped': True, 'reason': 'Pinned source is only a model.'}
        ]}))
        row = {'cve': cve, 'url': url, 'gone_reason': 'unavailable', 'repo': 123}
        base_repo = {'nameWithOwner': name, 'databaseId': 123, 'isPrivate': False,
                     'visibility': 'PUBLIC', 'isDisabled': False, 'stargazerCount': 3,
                     'pushedAt': '2026-12-08T00:00:00Z',
                     'root': {'entries': [{'name': 'exploit.py', 'type': 'blob'}]}}
        with patch.object(source_artifacts, 'REVIEWS', registry), self.recovery_context():
            for revision, expected in ((None, 0), ('a' * 40, 0), ('b' * 40, 1)):
                with self.subTest(revision=revision):
                    path.write_text(empty)
                    repo = {**base_repo, 'defaultBranchRef': (
                        {'target': {'oid': revision}} if revision else None)}
                    recovery = {name: None}
                    with patch.object(audit, 'http_json', return_value={'data': {'r0': repo}}) as fetch:
                        _, healthy, _ = audit.survey(update_cves.GitHubClient('test'), [name],
                                                     recovery=recovery)
                    self.assertIn('defaultBranchRef { target { oid } }',
                                  fetch.call_args.kwargs['data']['query'])
                    health.record(healthy=healthy)
                    self.assertEqual(audit.restore_recovered({'x': row}, recovery, set()), expected)
                    self.assertEqual(update_cves.section_links(path.read_text(), '#### Github'),
                                     [f'{url}/tree/{revision}'] if expected else [])

    def test_scoped_exclusion_does_not_restore_rejected_pinned_file_after_head_moves(self):
        cve, name = 'CVE-2026-1234', 'owner/cve-2026-1234'
        url = f'https://github.com/{name}/blob/{"a" * 40}/poc.py'
        path = self.cves / f'2026/{cve}.md'
        empty = '### POC\n\n#### Collections\nNo PoCs from collections.\n'
        path.write_text(empty)
        registry = self.root / 'reviews.json'
        registry.write_text(json.dumps({'version': 1, 'reviews': [], 'exclusions': [
            {'cve': cve, 'repository': name, 'revision': 'a' * 40,
             'revision_scoped': True, 'reason': 'Pinned source is only a model.'}
        ]}))
        repo = {'nameWithOwner': name, 'databaseId': 123, 'isPrivate': False,
                'visibility': 'PUBLIC', 'isDisabled': False, 'defaultBranchRef': {'target': {'oid': 'b' * 40}}}
        row = {'cve': cve, 'url': url, 'gone_reason': 'unavailable',
               'repo': 123, 'field': 'collections'}
        with patch.object(source_artifacts, 'REVIEWS', registry), self.recovery_context():
            self.assertEqual(audit.restore_recovered({'x': row}, {name: repo}, {url}), 0)
        self.assertEqual(path.read_text(), empty)

    def test_recovery_respects_withdrawal_rejection_and_repository_identity(self):
        cve, name = 'CVE-2026-1234', 'owner/cve-2026-1234'
        url = 'https://github.com/' + name
        path = self.cves / f'2026/{cve}.md'
        empty = '### Description\nExample\n\n### POC\n\n#### Github\nNo PoCs found on GitHub currently.\n'
        row = {'cve': cve, 'url': url, 'gone_reason': 'unavailable', 'repo': 123}
        repo = {'nameWithOwner': name, 'databaseId': 123, 'isPrivate': False, 'visibility': 'PUBLIC', 'isDisabled': False,
                'root': {'entries': [{'name': 'exploit.py', 'type': 'blob'}]}}
        cases = [({'gone_reason': 'withdrawn'}, {}, {}), ({}, {'databaseId': 456}, {}),
                 ({}, {'isPrivate': True, 'visibility': 'PRIVATE'}, {}),
                 ({}, {}, {'blacklist': [name]}), ({}, {}, {'sources': [(cve, name)]}),
                 ({}, {}, {'excluded': [(cve, build_site.link_key(url))]}),
                 ({}, {}, {'metadata': {cve: {'rejected': True}}})]
        for row_change, repo_change, options in cases:
            with self.subTest(row=row_change, repo=repo_change, options=options), self.recovery_context(**options):
                path.write_text(empty)
                self.assertEqual(audit.restore_recovered({'x': {**row, **row_change}},
                                                         {name: {**repo, **repo_change}}, {url}), 0)
                self.assertEqual(path.read_text(), empty)

    def test_recovery_does_not_turn_managed_review_into_permanent_approval(self):
        cve, url = 'CVE-2026-1234', 'https://example.org/exploit.py'
        pair = (cve, build_site.link_key(url))
        path = self.cves / f'2026/{cve}.md'
        path.write_text('### Description\nExample\n\n#### Reference\nNo PoCs from references.\n')
        ledger = {'x': {'cve': cve, 'url': url, 'gone_reason': 'unavailable'}}
        with self.recovery_context(managed=[pair]):
            self.assertEqual(audit.restore_recovered(ledger, {}, {url}), 0)
        with self.recovery_context(managed=[pair], verified=[pair]):
            self.assertEqual(audit.restore_recovered(ledger, {}, {url}), 1)
        self.assertIn(url, (self.index/'references.txt').read_text())
        self.assertFalse((self.index/'reference_pocs.txt').exists())

    def test_metadata_only_recovery_remains_revocable(self):
        cve, url = 'CVE-2026-1234', 'https://example.org/advisory/42'
        path = self.cves / f'2026/{cve}.md'
        path.write_text('### Description\nExample\n\n#### Reference\nNo PoCs from references.\n')
        ledger = {'x': {'cve': cve, 'url': url, 'gone_reason': 'unavailable'}}
        with self.recovery_context(metadata={cve: {'advisories': [[url, ['Exploit']]]}}):
            self.assertEqual(audit.restore_recovered(ledger, {}, {url}), 1)
        self.assertIn(url, (self.index/'references.txt').read_text())
        self.assertFalse((self.index/'reference_pocs.txt').exists())
        self.assertFalse(build_site.reference_is_verified_poc(cve, url, {}, set()))

    def test_recovered_file_requires_public_repository_and_original_identity(self):
        cve, name = 'CVE-2026-1234', 'owner/repo'
        url = 'https://github.com/' + name + '/blob/main/poc.py'
        path = self.cves / f'2026/{cve}.md'
        empty = '### Description\nExample\n\n#### Collections\nNo PoCs from collections.\n'
        row = {'cve': cve, 'url': url, 'gone_reason': 'unavailable', 'gone': '2026-10-01T00:00:00Z', 'field': 'collections'}
        repos = [None, {'isPrivate': True, 'visibility': 'PRIVATE', 'databaseId': 12},
                 {'isPrivate': False, 'visibility': 'PUBLIC', 'isDisabled': False, 'databaseId': 99}]
        with self.recovery_context():
            for repo in repos:
                path.write_text(empty)
                self.assertEqual(audit.restore_recovered({'x': {**row, 'repo': 12}}, {name: repo}, {url}), 0)
            public = {'isPrivate': False, 'visibility': 'PUBLIC', 'isDisabled': False, 'createdAt': '2026-10-02T00:00:00Z'}
            self.assertEqual(audit.restore_recovered({'x': row}, {name: public}, {url}), 0)
            public['createdAt'] = '2026-09-01T00:00:00Z'
            path.write_text('<!-- CVE record: ABSENT -->\n' + empty)
            self.assertEqual(audit.restore_recovered({'x': row}, {name: public}, {url}), 0)
            path.write_text(empty)
            with patch.object(update_cves, 'load_record_state', return_value={cve: {'status': 'REJECTED'}}):
                self.assertEqual(audit.restore_recovered({'x': row}, {name: public}, {url}), 0)
            self.assertEqual(audit.restore_recovered({'x': row}, {name: public}, {url}), 1)

    def test_redirect_to_homepage_or_login_is_not_recovery_evidence(self):
        url = 'https://github.com/owner/poc'
        response = MagicMock()
        response.__enter__.return_value.status = 200
        for final in ('https://github.com/', 'https://github.com/login', 'https://example.org/'):
            response.__enter__.return_value.geturl.return_value = final
            with patch.object(health.request, 'urlopen', return_value=response):
                self.assertIsNone(health.check_url(url))
        response.__enter__.return_value.geturl.return_value = 'https://github.com/renamed/poc'
        with patch.object(health.request, 'urlopen', return_value=response):
            self.assertTrue(health.check_url(url))

    def test_hourly_refresh_withdraws_confirmed_dead_repo_and_schedules_recovery(self):
        url = 'https://github.com/owner/gone'
        entries = [{'poc': [url, 'https://github.com/owner/flaky']}]
        cache, state = self.index/'repo_meta.json', self.root/'metadata_state.json'
        cache.write_text('{"owner/gone":[10,"2026-10-21"],"owner/flaky":[0,"2026-10-21"]}')
        with patch.multiple(metadata, METADATA=cache, STATE=state), \
                patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                               build_trending=lambda _: [], build_landed=lambda *a: []), \
                patch.object(metadata, 'survey', return_value=({}, {'owner/gone'}, {'owner/flaky'}, set())), \
                patch.object(health, 'check_url', return_value=False), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(audit, 'prune_unavailable') as prune, \
                patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '0']):
            self.assertEqual(metadata.main(), 1)
            prune.assert_called_once()
        self.assertTrue(health.unavailable(url))
        self.assertEqual(json.loads(cache.read_text()), {'owner/flaky': [0, '2026-10-21']})
        self.assertIn('owner/gone', json.loads(state.read_text())['retries'])
        self.assertIn('owner/flaky', json.loads(state.read_text())['retries'])
        # Still eligible after removal from the live index, unless cooling down.
        self.assertEqual(metadata.scope([], {}, [], '', 10)[0], ['owner/gone'])
        self.assertEqual(metadata.scope([], {}, [], '', 10, {'owner/gone'})[0], [])
        self.assertEqual(metadata.scope([], {}, [{'url': 'https://github.com/owner/flaky'}], '', 10,
                                        {'owner/gone', 'owner/flaky'})[0], ['owner/flaky'])

    def test_confirmed_missing_repository_does_not_leave_metadata_unknown(self):
        url = 'https://github.com/owner/gone'
        entries = [{'poc': [url]}]
        cache, state = self.index/'repo_meta.json', self.root/'metadata_state.json'
        cache.write_text('{"owner/gone":[10,"2026-10-21"]}')
        with patch.multiple(metadata, METADATA=cache, STATE=state), \
                patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                               build_trending=lambda _: [], build_landed=lambda *a: []), \
                patch.object(metadata, 'survey', return_value=({}, {'owner/gone'}, set(), set())), \
                patch.object(health, 'check_url', return_value=False), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(audit, 'prune_unavailable'), \
                patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '0']):
            self.assertEqual(metadata.main(), 0)
        self.assertTrue(health.unavailable(url))
        self.assertFalse(json.loads(state.read_text())['retries']['owner/gone']['unverified'])

    def test_hourly_disabled_repository_keeps_archive_and_recovery_retry(self):
        name, cve = 'old-owner/disabled', 'CVE-2026-1234'
        source = f'https://github.com/{name}'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        entries = [{'cve': cve, 'poc': [archive_url]}]
        cache = self.index / 'repo_meta.json'
        cache.write_text(json.dumps({name: [10, '2026-12-19']}))
        state = self.index / 'repo_metadata_state.json'
        state.write_text(json.dumps({'retries': {name: {
            'attempts': 13, 'after': '2000-01-01T00:00:00+00:00', 'unverified': True}}}))
        payload = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        disabled = HTTPError('https://github.com/new-owner/disabled', 451, 'Disabled',
                             {'x-disabled': 'true'}, None)
        with patch.object(metadata, 'METADATA', cache), \
                patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                               build_trending=lambda _: [], build_landed=lambda *args: []), \
                patch('releases.load_ledger', return_value={'old': {
                    'cve': cve, 'url': source, 'repo': 12}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(metadata, 'http_json', return_value=payload), \
                patch.object(health.request, 'urlopen', side_effect=disabled), \
                patch.object(audit, 'prune_unavailable'), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '0']):
            self.assertEqual(metadata.main(), 0)
            self.assertEqual(metadata.outstanding_repository_metadata(), set())
        self.assertEqual(json.loads(cache.read_text()), {})
        self.assertTrue(health.unavailable(source))
        self.assertFalse(health.unavailable(archive_url))
        row = json.loads(state.read_text())['retries'][name]
        self.assertFalse(row['unverified'])
        self.assertEqual(row['attempts'], 14)

    def test_hourly_cache_eviction_failure_keeps_health_unconfirmed(self):
        name, cve = 'owner/disabled', 'CVE-2026-1234'
        source = f'https://github.com/{name}'
        cache = self.index / 'repo_meta.json'
        original = {name: [10, '2026-12-19']}
        cache.write_text(json.dumps(original))
        state = self.index / 'repo_metadata_state.json'
        absent = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        disabled = HTTPError(source, 451, 'Disabled', {'x-disabled': 'true'}, None)
        real_save = metadata.save

        def fail_cache(path, value):
            if path == cache:
                raise OSError('cache write failed')
            real_save(path, value)

        with patch.object(metadata, 'METADATA', cache), \
                patch.multiple(build_site, build_cve_list=lambda _: ([{
                    'cve': cve, 'poc': [source]}], 1),
                               build_trending=lambda _: [], build_landed=lambda *args: []), \
                patch('releases.load_ledger', return_value={}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(metadata, 'http_json', return_value=absent), \
                patch.object(health.request, 'urlopen', side_effect=disabled), \
                patch.object(metadata, 'save', side_effect=fail_cache), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '0']):
            with self.assertRaisesRegex(OSError, 'cache write failed'):
                metadata.main()
        self.assertEqual(json.loads(cache.read_text()), original)
        self.assertFalse(health.unavailable(source))
        self.assertTrue(json.loads(state.read_text())['retries'][name]['unverified'])

    def test_hourly_recheck_decides_health_before_pruning_source(self):
        name, cve = 'owner/disabled', 'CVE-2026-1234'
        source = f'https://github.com/{name}'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        absent = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        for label, identifier, expected in [('restored', 12, 0), ('replacement', 99, 1),
                                            ('unknown', None, 1)]:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                index, cves = root / 'index', root / 'cves'
                index.mkdir()
                (cves / '2026').mkdir(parents=True)
                path = cves / '2026/CVE-2026-1234.md'
                path.write_text(f'#### Github\n- {source}\n')
                cache, state = index / 'repo_meta.json', index / 'repo_metadata_state.json'
                cache.write_text(json.dumps({name: [10, '2026-12-19']}))

                def build(_blacklist):
                    if health.unavailable(source):
                        return [{'cve': cve, 'poc': [archive_url]}], 1
                    if source in path.read_text():
                        return [{'cve': cve, 'poc': [source]}], 1
                    return [], 1

                found = {'data': {'r0': {'databaseId': identifier, 'isPrivate': False,
                                         'visibility': 'PUBLIC', 'isDisabled': False, 'stargazerCount': 20,
                                         'pushedAt': '2026-12-20T00:00:00Z'}}}
                disabled = HTTPError(source, 451, 'Disabled', {'x-disabled': 'true'}, None)
                with patch.object(health, 'STATE', index / 'link_health.json'), \
                        patch.multiple(audit, ROOT=root, INDEX=index, CVES=cves,
                                       GITHUB_LIST=index / 'github.txt',
                                       REFERENCE_LIST=index / 'references.txt'), \
                        patch.multiple(metadata, METADATA=cache, STATE=state), \
                        patch.multiple(build_site, build_cve_list=build,
                                       build_trending=lambda _: [], build_landed=lambda *args: []), \
                        patch('releases.load_ledger', return_value={'old': {
                            'cve': cve, 'url': source, 'repo': 12}}), \
                        patch('archive_pocs.load_records', return_value={}), \
                        patch.object(metadata, 'http_json', side_effect=[absent, found]), \
                        patch.object(health.request, 'urlopen', side_effect=disabled) as get, \
                        patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                        patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '0']):
                    health.load.cache_clear()
                    self.assertEqual(metadata.main(), 0)
                    get.assert_called_once()
                    self.assertEqual(metadata.outstanding_repository_metadata(), set())
                    self.assertEqual(health.unavailable(source), bool(expected))
                    self.assertEqual(source in path.read_text(), not expected)
                    self.assertEqual(json.loads(cache.read_text()),
                                     {} if expected else {name: [20, '2026-12-20']})
                    retries = json.loads(state.read_text())['retries']
                    if expected:
                        self.assertTrue(retries[name]['unverified'])
                    else:
                        self.assertNotIn(name, retries)
                health.load.cache_clear()

    def test_public_200_without_archive_identity_cannot_restore_source(self):
        name, cve = 'owner/disabled', 'CVE-2026-1234'
        source = f'https://github.com/{name}'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- {source}\n')
        cache, state = self.index / 'repo_meta.json', self.index / 'repo_metadata_state.json'
        cache.write_text(json.dumps({name: [10, '2026-12-19']}))
        absent = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        disabled = HTTPError(source, 451, 'Disabled', {'x-disabled': 'true'}, None)
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.geturl.return_value = source
        response.read.return_value = b'x'

        def build(_blacklist):
            if health.unavailable(source):
                return [{'cve': cve, 'poc': [archive_url]}], 1
            return ([{'cve': cve, 'poc': [source]}], 1) if source in path.read_text() else ([], 1)

        with patch.multiple(audit, ROOT=self.root, INDEX=self.index, CVES=self.cves,
                            GITHUB_LIST=self.index / 'github.txt',
                            REFERENCE_LIST=self.index / 'references.txt'), \
                patch.multiple(metadata, METADATA=cache, STATE=state), \
                patch.multiple(build_site, build_cve_list=build,
                               build_trending=lambda _: [], build_landed=lambda *args: []), \
                patch('releases.load_ledger', return_value={'old': {
                    'cve': cve, 'url': source, 'repo': 12}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(metadata, 'http_json', side_effect=[absent, absent]), \
                patch.object(health.request, 'urlopen', side_effect=[disabled, response]) as get, \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '0']):
            self.assertEqual(metadata.main(), 0)
            self.assertEqual(get.call_count, 2)
            self.assertTrue(health.unavailable(source))
            self.assertEqual(build(None)[0][0]['poc'], [archive_url])
            self.assertNotIn(source, path.read_text())
            self.assertTrue(json.loads(state.read_text())['retries'][name]['unverified'])

    def test_post_check_failure_is_checkpointed_before_cache_write(self):
        name, cve = 'owner/archived', 'CVE-2026-1234'
        source = f'https://github.com/{name}/blob/main/poc.py'
        root_url = f'https://github.com/{name}'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- {source}\n')
        cache, state = self.index / 'repo_meta.json', self.index / 'repo_metadata_state.json'
        cache.write_text(json.dumps({name: [1, '2026-12-19']}))
        deadline = '9999-01-01T00:00:00+00:00'
        state.write_text(json.dumps({'retries': {name: {
            'attempts': 1, 'after': deadline, 'unverified': True}}}))
        first = {'data': {'r0': {'databaseId': 99, 'isPrivate': False,
                                 'visibility': 'PUBLIC', 'isDisabled': False, 'stargazerCount': 990,
                                 'pushedAt': '2026-12-20T00:00:00Z'}}}
        absent = {'data': {'r0': None}, 'errors': [{'type': 'NOT_FOUND', 'path': ['r0']}]}
        real_save = metadata.save
        cache_writes = [0]

        def fail_final_cache(path, value):
            if path == cache:
                cache_writes[0] += 1
                if cache_writes[0] == 1:
                    self.assertFalse(health.unavailable(source))
                if cache_writes[0] == 2:
                    raise OSError('final cache write failed')
            real_save(path, value)

        def get(req, *, timeout):
            status = 404 if req.full_url == source else 451
            raise HTTPError(req.full_url, status, 'Unavailable',
                            {'x-disabled': 'true'} if status == 451 else {}, None)

        def build(_blacklist):
            link = archive_url if health.unavailable(source) else source
            return ([{'cve': cve, 'poc': [link]}], 1) if link == archive_url or source in path.read_text() else ([], 1)

        with patch.multiple(audit, ROOT=self.root, INDEX=self.index, CVES=self.cves,
                            GITHUB_LIST=self.index / 'github.txt',
                            REFERENCE_LIST=self.index / 'references.txt'), \
                patch.multiple(metadata, METADATA=cache, STATE=state), \
                patch.multiple(build_site, build_cve_list=build,
                               build_trending=lambda _: [{'url': root_url}],
                               build_landed=lambda *args: []), \
                patch('releases.load_ledger', return_value={'old': {
                    'cve': cve, 'url': source, 'repo': 12}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(metadata, 'http_json', side_effect=[first, absent]), \
                patch.object(health.request, 'urlopen', side_effect=get), \
                patch.object(metadata, 'save', side_effect=fail_final_cache), \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '1']):
            with self.assertRaisesRegex(OSError, 'final cache write failed'):
                metadata.main()
            self.assertEqual(build(None)[0][0]['poc'], [archive_url])
        self.assertEqual(cache_writes[0], 2)
        self.assertEqual(json.loads(cache.read_text()), {})
        self.assertFalse(health.unavailable(root_url))
        self.assertTrue(health.unavailable(source))
        retry = json.loads(state.read_text())['retries'][name]
        self.assertTrue(retry['unverified'])
        self.assertEqual(retry['after'], deadline)
        self.assertIn(source, path.read_text())

    def test_artifact_404_exposes_archive_identity_before_metadata_write(self):
        name, cve = 'owner/archived', 'CVE-2026-1234'
        source = f'https://github.com/{name}/blob/main/poc.py'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        for label, identifier in [('replacement', 99), ('unknown', None)]:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                index, cves = root / 'index', root / 'cves'
                index.mkdir()
                (cves / '2026').mkdir(parents=True)
                path = cves / '2026/CVE-2026-1234.md'
                path.write_text(f'#### Github\n- {source}\n')
                cache, state = index / 'repo_meta.json', index / 'repo_metadata_state.json'
                cache.write_text(json.dumps({name: [1, '2026-12-19']}))

                def build(_blacklist):
                    link = archive_url if health.unavailable(source) else source
                    return ([{'cve': cve, 'poc': [link]}], 1) if link == archive_url or source in path.read_text() else ([], 1)

                first = {'data': {'r0': {'databaseId': 99, 'isPrivate': False,
                                         'visibility': 'PUBLIC', 'isDisabled': False, 'stargazerCount': 990,
                                         'pushedAt': '2026-12-20T00:00:00Z'}}}
                second = {'data': {'r0': {'databaseId': identifier, 'isPrivate': False,
                                          'visibility': 'PUBLIC', 'isDisabled': False, 'stargazerCount': 990,
                                          'pushedAt': '2026-12-20T00:00:00Z'}}}

                def gone(req, *, timeout):
                    raise HTTPError(req.full_url, 404, 'Not found', {}, None)

                with patch.object(health, 'STATE', index / 'link_health.json'), \
                        patch.multiple(audit, ROOT=root, INDEX=index, CVES=cves,
                                       GITHUB_LIST=index / 'github.txt',
                                       REFERENCE_LIST=index / 'references.txt'), \
                        patch.multiple(metadata, METADATA=cache, STATE=state), \
                        patch.multiple(build_site, build_cve_list=build,
                                       build_trending=lambda _: [], build_landed=lambda *args: []), \
                        patch('releases.load_ledger', return_value={'old': {
                            'cve': cve, 'url': source, 'repo': 12}}), \
                        patch('archive_pocs.load_records', return_value={}), \
                        patch.object(metadata, 'http_json', side_effect=[first, second]), \
                        patch.object(health.request, 'urlopen', side_effect=gone) as get, \
                        patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                        patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '1']):
                    health.load.cache_clear()
                    self.assertEqual(metadata.main(), 0)
                    get.assert_called_once()
                    self.assertEqual(metadata.outstanding_repository_metadata(), set())
                    self.assertEqual(build(None)[0][0]['poc'], [archive_url])
                    self.assertNotIn(source, path.read_text())
                    self.assertEqual(json.loads(cache.read_text()), {})
                    self.assertTrue(json.loads(state.read_text())['retries'][name]['unverified'])
                health.load.cache_clear()

    def test_unknown_archive_identity_cannot_restore_evicted_stars(self):
        checked, pending, cve = 'owner/a-checked', 'owner/z-pending', 'CVE-2026-1234'
        source = f'https://github.com/{pending}/blob/main/poc.py'
        archive_url = f'https://web.archive.org/web/20261220000000/{source}'
        cache, state = self.index / 'repo_meta.json', self.index / 'repo_metadata_state.json'
        cache.write_text(json.dumps({checked: [1, '2026-12-19'], pending: [99, '2026-12-19']}))
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text(f'#### Github\n- https://github.com/{checked}\n- {source}\n')

        def build(_blacklist):
            links = [f'https://github.com/{checked}']
            if health.unavailable(source):
                links.append(archive_url)
            elif source in path.read_text():
                links.append(source)
            return [{'cve': cve, 'poc': links}], 1

        def gone(req, *, timeout):
            self.assertEqual(req.full_url, source)
            raise HTTPError(source, 404, 'Not found', {}, None)

        with patch.multiple(audit, ROOT=self.root, INDEX=self.index, CVES=self.cves,
                            GITHUB_LIST=self.index / 'github.txt',
                            REFERENCE_LIST=self.index / 'references.txt'), \
                patch.multiple(metadata, METADATA=cache, STATE=state), \
                patch.multiple(build_site, build_cve_list=build,
                               build_trending=lambda _: [], build_landed=lambda *args: []), \
                patch('releases.load_ledger', return_value={'old': {'cve': cve, 'url': source}}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(metadata, 'http_json', return_value={'data': {'r0': {
                    'databaseId': 11, 'isPrivate': False, 'visibility': 'PUBLIC', 'isDisabled': False,
                    'stargazerCount': 2, 'pushedAt': '2026-12-20T00:00:00Z'}}}), \
                patch.object(health.request, 'urlopen', side_effect=gone) as get, \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '1']):
            self.assertEqual(metadata.main(), 0)
            get.assert_called_once()
            self.assertEqual(metadata.outstanding_repository_metadata(), set())
            self.assertIn(archive_url, build(None)[0][0]['poc'])
        self.assertEqual(json.loads(cache.read_text()), {checked: [2, '2026-12-20']})
        self.assertTrue(json.loads(state.read_text())['retries'][pending]['unverified'])

    def test_summary_deduplicates_rotated_and_new_artifact_archive_lookups(self):
        cve, names = 'CVE-2026-1234', ('owner/a', 'owner/b', 'owner/c')
        sources = [f'https://github.com/{name}/blob/main/poc.py' for name in names]
        archives = [f'https://web.archive.org/web/20261220000000/{source}' for source in sources]
        path = self.cves / '2026/CVE-2026-1234.md'
        path.write_text('#### Github\n' + ''.join(f'- {source}\n' for source in sources))
        cache, state = self.index / 'repo_meta.json', self.index / 'repo_metadata_state.json'
        cache.write_text(json.dumps({name: [1, '2026-12-19'] for name in names}))
        state.write_text(json.dumps({'reference_cursor': sources[0]}))
        output = StringIO()

        def build(_blacklist):
            text = path.read_text()
            links = [archives[i] if health.unavailable(source) else source
                     for i, source in enumerate(sources)
                     if health.unavailable(source) or source in text]
            return [{'cve': cve, 'poc': links}], 1

        def repo(identifier):
            return {'databaseId': identifier, 'isPrivate': False, 'visibility': 'PUBLIC', 'isDisabled': False,
                    'stargazerCount': identifier, 'pushedAt': '2026-12-20T00:00:00Z'}

        def gone(req, *, timeout):
            raise HTTPError(req.full_url, 404, 'Not found', {}, None)

        with patch.multiple(audit, ROOT=self.root, INDEX=self.index, CVES=self.cves,
                            GITHUB_LIST=self.index / 'github.txt',
                            REFERENCE_LIST=self.index / 'references.txt'), \
                patch.multiple(metadata, METADATA=cache, STATE=state), \
                patch.multiple(build_site, build_cve_list=build,
                               build_trending=lambda _: [], build_landed=lambda *args: []), \
                patch('releases.load_ledger', return_value={str(i): {
                    'cve': cve, 'url': source, 'repo': i + 12} for i, source in enumerate(sources)}), \
                patch('archive_pocs.load_records', return_value={}), \
                patch.object(metadata, 'http_json', side_effect=[
                    {'data': {'r0': repo(12), 'r1': repo(13)}},
                    {'data': {'r0': repo(13), 'r1': repo(14)}}]) as graphql, \
                patch.object(health.request, 'urlopen', side_effect=gone) as get, \
                patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '2', '--references', '2']), \
                redirect_stdout(output):
            self.assertEqual(metadata.main(), 0)
            self.assertEqual(get.call_count, 2)
            self.assertEqual(graphql.call_count, 2)
            self.assertEqual(build(None)[0][0]['poc'], [sources[0], *archives[1:]])
        self.assertIn('Repository metadata: 3 checked, 3 refreshed', output.getvalue())

    def test_corrupt_state_fails_instead_of_republishing_everything(self):
        self.state.write_text('{"repositories":[]}')
        with self.assertRaises(ValueError):
            health.unavailable('https://github.com/owner/poc')


if __name__ == '__main__':
    unittest.main()
