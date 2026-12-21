from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_site
import sync_repo_metadata as metadata
from update_cves import GitHubClient


class RepositoryMetadataTests(unittest.TestCase):
    def setUp(self):
        health = patch('link_health.load', return_value={'repositories': {}, 'urls': {}})
        health.start()
        self.addCleanup(health.stop)
        summary = patch.dict(metadata.os.environ, {'GITHUB_STEP_SUMMARY': ''})
        summary.start()
        self.addCleanup(summary.stop)

    def test_legacy_retry_does_not_inherit_confirmed_missing_status(self):
        name = 'owner/ambiguous'
        retries = {name: {'attempts': 1, 'after': '9999-01-01T00:00:00+00:00'}}
        with patch.object(metadata.link_health, 'load', return_value={
                'repositories': {name: '2026-12-19T00:00:00Z'}, 'urls': {}}):
            self.assertEqual(metadata.unresolved_published_retries(retries, {name}), {name})
            retries[name]['unverified'] = False
            self.assertEqual(metadata.unresolved_published_retries(retries, {name}), set())

    def test_external_early_failure_keeps_existing_retry_deadline(self):
        name, deadline = 'owner/poc', '9999-01-01T00:00:00+00:00'
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / 'state.json'
            state.write_text(json.dumps({'retries': {name: {
                'attempts': 1, 'after': deadline, 'unverified': True}}}))
            with patch.object(metadata, 'STATE', state):
                metadata.mark_unverified_retries([name])
            retry = json.loads(state.read_text())['retries'][name]
            self.assertEqual((retry['attempts'], retry['after']), (2, deadline))

    def test_archive_source_repository_id_prevents_replacement_stars_and_retry_clear(self):
        name, cve = 'owner/archived', 'CVE-2026-1234'
        source = f'https://github.com/{name}/blob/main/poc.py'
        archive = f'https://web.archive.org/web/20261220000000/{source}'
        entries = [{'cve': cve, 'poc': [archive]}]
        ledger = {'old': {'cve': cve, 'url': source, 'repo': 12}}
        self.assertEqual(metadata.archived_repository_requirements(entries, ledger, {}),
                         ({name}, {name: {'12'}}))
        raw_archive = ('https://web.archive.org/web/20261220000000/'
                       'https://raw.githubusercontent.com/owner/archived/main/poc.py')
        raw_source = 'https://raw.githubusercontent.com/owner/archived/main/poc.py'
        records = {raw_source: {'parents': {source: source}}}
        self.assertEqual(metadata.archived_repository_requirements([{'cve': cve, 'poc': [raw_archive]}],
                                                                  ledger, records),
                         ({name}, {name: {'12'}}))
        unrelated = f'https://github.com/{name}/blob/main/other.py'
        self.assertEqual(metadata.archived_repository_requirements(entries, {
            'other': {'cve': cve, 'url': unrelated, 'repo': 99}}, {}), ({name}, {}))
        payload = {'data': {'r0': {'databaseId': 99, 'isPrivate': False,
                                  'visibility': 'PUBLIC', 'isDisabled': False, 'stargazerCount': 990,
                                  'pushedAt': '2026-12-20T00:00:00Z'}}}
        with patch.object(metadata, 'http_json', return_value=payload):
            self.assertEqual(metadata.survey([name], GitHubClient('test'), {name: {'12'}}),
                             ({}, set(), {name}, {name}))
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({name: [1, '2026-12-19']}))
            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch('releases.load_ledger', return_value=ledger), \
                    patch.object(metadata, 'http_json', return_value=payload), \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '0']):
                self.assertEqual(metadata.main(), 0)
                self.assertEqual(metadata.outstanding_repository_metadata(), set())
            self.assertEqual(json.loads(cache.read_text()), {})
            self.assertTrue(json.loads(state.read_text())['retries'][name]['unverified'])

    def test_archive_and_direct_link_wait_for_transient_metadata_recovery(self):
        name, cve = 'owner/archived', 'CVE-2026-1234'
        source = f'https://github.com/{name}/blob/main/poc.py'
        archive = f'https://web.archive.org/web/20261220000000/{source}'
        entries = [{'cve': cve, 'poc': [archive, f'https://github.com/{name}']}]
        missing = {'data': {'r0': None}, 'errors': [{'type': 'INTERNAL', 'path': ['r0']}]}
        restored = {'data': {'r0': {'databaseId': 12, 'isPrivate': False,
                                    'visibility': 'PUBLIC', 'isDisabled': False,
                                    'stargazerCount': 3, 'pushedAt': '2026-12-20T00:00:00Z'}}}
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text('{}')
            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch('releases.load_ledger', return_value={'old': {
                        'cve': cve, 'url': source, 'repo': 12}}), \
                    patch('archive_pocs.load_records', return_value={}), \
                    patch.object(metadata, 'http_json', side_effect=[missing, restored]), \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '0']):
                self.assertEqual(metadata.main(), 1)
                self.assertEqual(metadata.outstanding_repository_metadata(), {name})
                self.assertEqual(metadata.main(), 0)
                self.assertEqual(metadata.outstanding_repository_metadata(), set())
            self.assertEqual(json.loads(cache.read_text()), {name: [3, '2026-12-20']})
            self.assertNotIn(name, json.loads(state.read_text())['retries'])

    def test_priority_covers_missing_curated_and_frontpage_repositories(self):
        entries = [{"poc": ["https://github.com/owner/older", "https://github.com/owner/front"],
                    "collections": ["https://github.com/collection/new/blob/main/poc.py"],
                    "nuclei": ["https://github.com/vendor/templates/blob/main/check.yaml"]}]
        stored = {"owner/older": [1, ""], "owner/front": [0, ""], "vendor/templates": [100, ""]}
        selected, cursor = metadata.scope(entries, stored, [{"url": "https://github.com/owner/front"}],
                                          "owner/front", 1)
        self.assertEqual(selected, ["collection/new", "owner/front", "owner/older"])
        self.assertEqual(cursor, "owner/older")

    def test_partial_failure_keeps_zero_and_alias_keys_without_inventing_counts(self):
        public = {"nameWithOwner": "renamed/new", "isPrivate": False, "visibility": "PUBLIC", "isDisabled": False,
                  "stargazerCount": 0, "pushedAt": "2026-10-21T09:00:00Z"}
        payload = {"data": {"r0": public, "r1": None, "r2": None,
                            "r3": {**public, "stargazerCount": None},
                            "r4": {**public, "visibility": "PRIVATE"}},
                   "errors": [{"type": "NOT_FOUND", "path": ["r1"]},
                              {"type": "INTERNAL", "path": ["r2"]}]}
        with patch.object(metadata, "http_json", return_value=payload):
            readings, unavailable, failed, conflicts = metadata.survey(
                ["owner/old", "owner/deleted", "owner/failed", "owner/partial", "owner/private"], GitHubClient("test"))
        self.assertEqual(readings, {"owner/old": [0, "2026-10-21"]})
        self.assertEqual(unavailable, {"owner/deleted", "owner/private"})
        self.assertEqual(failed, {"owner/failed", "owner/partial"})
        self.assertEqual(conflicts, set())

    def test_rest_observations_fill_the_same_cache_used_by_search(self):
        with tempfile.TemporaryDirectory() as directory:
            target, state = Path(directory) / "metadata.json", Path(directory) / "state.json"
            target.write_text('{"existing/poc":[50,"2026-01-01"]}')
            with patch.multiple(metadata, METADATA=target, STATE=state), \
                    patch.object(build_site, 'build_cve_list', return_value=([], 0)):
                metadata.remember([
                    {"html_url": "https://github.com/Owner/New/blob/main/poc.py", "stargazers_count": 0,
                     "pushed_at": "2026-10-21T09:00:00Z"},
                    {"html_url": "https://github.com/owner/unknown", "stargazers_count": None},
                    {"html_url": "https://github.com/owner/private", "stargazers_count": 100, "private": True},
                    {"html_url": "https://github.com/owner/disabled", "stargazers_count": 100,
                     "disabled": True},
                ])
            self.assertEqual(json.loads(target.read_text()),
                             {"existing/poc": [50, "2026-01-01"], "owner/new": [0, "2026-10-21"]})

    def test_rest_observations_require_archived_source_identity(self):
        name, cve = 'owner/archived', 'CVE-2026-1234'
        source = f'https://github.com/{name}/blob/main/poc.py'
        entries = [{'cve': cve, 'poc': [f'https://web.archive.org/web/20261220000000/{source}']}]
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({name: [1, '2026-12-19']}))
            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.object(build_site, 'build_cve_list', return_value=(entries, 1)), \
                    patch('releases.load_ledger', return_value={'old': {
                        'cve': cve, 'url': source, 'repo': 12}}), \
                    patch('archive_pocs.load_records', return_value={}):
                base = {'html_url': f'https://github.com/{name}', 'stargazers_count': 99,
                        'pushed_at': '2026-12-20T00:00:00Z'}
                metadata.remember([{**base, 'id': 99}])
                self.assertEqual(json.loads(cache.read_text()), {})
                self.assertTrue(json.loads(state.read_text())['retries'][name]['unverified'])
                cache.write_text(json.dumps({name: [1, '2026-12-19']}))
                metadata.remember([base])
                self.assertEqual(json.loads(cache.read_text()), {name: [1, '2026-12-19']})
                metadata.remember([{**base, 'id': 12}])
                self.assertEqual(json.loads(cache.read_text()), {name: [99, '2026-12-20']})
                self.assertNotIn(name, json.loads(state.read_text())['retries'])

    def test_rest_observations_cannot_rewrite_malformed_cached_rows(self):
        invalid = '{"owner/bad":[null,"2026-12-19"]}'
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(invalid)
            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.object(build_site, 'build_cve_list', return_value=([], 0)):
                with self.assertRaisesRegex(ValueError, 'Invalid repository metadata'):
                    metadata.remember([{'html_url': 'https://github.com/owner/good',
                                        'stargazers_count': 1, 'pushed_at': '2026-12-20T00:00:00Z'}])
            self.assertEqual(cache.read_text(), invalid)
            self.assertFalse(state.exists())

    def test_null_graphql_identity_preserves_cached_archive_metadata(self):
        name = 'owner/archived'
        payload = {'data': {'r0': {'databaseId': None, 'isPrivate': False,
                                  'visibility': 'PUBLIC', 'isDisabled': False, 'stargazerCount': 99,
                                  'pushedAt': '2026-12-20T00:00:00Z'}}}
        with patch.object(metadata, 'http_json', return_value=payload):
            self.assertEqual(metadata.survey([name], GitHubClient('test'), {name: {'12'}}),
                             ({}, set(), {name}, set()))

    def test_site_keeps_metadata_for_every_published_source_field(self):
        entries = [{field: [f"https://github.com/owner/{field}/blob/main/poc.txt"]
                    for field in ["poc", *(field for _, field in build_site.CURATED)]}]
        stored = {f"owner/{field}": [0, "2026-10-21"] for field in entries[0]}
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "metadata.json"
            target.write_text(json.dumps(stored | {"unlinked/repo": [50, ""]}))
            with patch.object(build_site, "REPO_META", target):
                self.assertEqual(build_site.build_repo_meta(entries), stored)

    def test_invalid_repository_cache_cannot_silently_erase_all_columns(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "metadata.json"
            for content in ('{', '[]', '{"owner/poc":[null,"2026-10-21"]}'):
                target.write_text(content)
                with self.subTest(content=content), patch.object(build_site, "REPO_META", target):
                    with self.assertRaises(ValueError):
                        build_site.build_repo_meta([])

    def test_refresh_failure_keeps_cached_values_and_advances_rotation(self):
        entries = [{"poc": ["https://github.com/owner/a", "https://github.com/owner/b"]}]
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({'owner/a': [7, '2026-10-20'], 'owner/b': [1, '2026-10-20']}))
            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda blocked: (entries, 1),
                                   build_trending=lambda blocked: [], build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', return_value=({}, set(), {'owner/a'}, set())), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']), \
                    patch('audit_poc_links.prune_unavailable'):
                self.assertEqual(metadata.main(), 1)
            saved = json.loads(state.read_text())
            self.assertEqual(saved['cursor'], 'owner/a')
            self.assertIn('owner/a', saved['retries'])
            self.assertEqual(json.loads(cache.read_text())['owner/a'][0], 7)
            selected, cursor = metadata.scope(entries, {}, [], saved['cursor'], 1, {'owner/a'})
            self.assertEqual((selected, cursor), (['owner/b'], 'owner/b'))

    def test_published_retry_recovers_during_cooldown_outside_rotation(self):
        names = ('owner/a', 'owner/m', 'owner/z')
        entries = [{'poc': [f'https://github.com/{name}' for name in names]}]
        with tempfile.TemporaryDirectory() as directory:
            cache, state, summary = (Path(directory) / name for name in ('metadata.json', 'state.json', 'summary'))
            cache.write_text(json.dumps({name: [1, '2026-10-21'] for name in names}))
            state.write_text(json.dumps({'cursor': 'owner/a', 'reference_cursor': 'saved',
                                         'other': 'retained', 'retries': {'owner/a': {
                                             'attempts': 1, 'after': '9999-01-01T00:00:00+00:00',
                                             'unverified': True}}}))
            calls = []

            def survey(selected, _client, _archive_ids):
                calls.append(selected)
                return ({name: [2, '2026-12-20'] for name in selected}, set(), set(), set())

            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', side_effect=survey), \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test', 'GITHUB_STEP_SUMMARY': str(summary)}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                self.assertEqual(metadata.main(), 0)
                self.assertEqual(calls, [['owner/a', 'owner/m']])
                self.assertIn('0 newly deferred, 0 direct repository link checks outstanding', summary.read_text())
                saved = json.loads(state.read_text())
                self.assertEqual(saved['cursor'], 'owner/m')
                self.assertEqual(saved['other'], 'retained')
                self.assertNotIn('owner/a', saved['retries'])
                self.assertEqual(metadata.main(), 0)
            self.assertEqual(calls[1], ['owner/z'])
            saved = json.loads(state.read_text())
            self.assertEqual(saved['cursor'], 'owner/z')
            self.assertEqual(saved['reference_cursor'], 'saved')
            self.assertNotIn('owner/a', saved['retries'])

    def test_published_legacy_retry_is_classified_before_its_old_cooldown(self):
        names = ('owner/a', 'owner/z')
        entries = [{'poc': [f'https://github.com/{name}' for name in names]}]
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({name: [1, '2026-12-19'] for name in names}))
            state.write_text(json.dumps({'cursor': 'owner/a', 'retries': {'owner/a': {
                'attempts': 1, 'after': '9999-01-01T00:00:00+00:00'}}}))

            def survey(selected, _client, _archive_ids):
                self.assertEqual(selected, ['owner/a', 'owner/z'])
                return ({name: [2, '2026-12-20'] for name in selected}, set(), set(), set())

            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', side_effect=survey), \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                self.assertEqual(metadata.main(), 0)
            self.assertNotIn('owner/a', json.loads(state.read_text())['retries'])

    def test_frontpage_retry_overrides_cooldown(self):
        entries = [{'poc': ['https://github.com/owner/a', 'https://github.com/owner/z']}]
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text('{"owner/a":[1,"2026-10-21"],"owner/z":[1,"2026-10-21"]}')
            state.write_text(json.dumps({'cursor': 'owner/a', 'retries': {'owner/a': {
                'attempts': 1, 'after': '9999-01-01T00:00:00+00:00', 'unverified': True}}}))

            def survey(selected, _client, _archive_ids):
                self.assertEqual(selected, ['owner/a', 'owner/z'])
                return ({name: [2, '2026-12-20'] for name in selected}, set(), set(), set())

            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [{'url': 'https://github.com/owner/a'}],
                                   build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', side_effect=survey), \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                self.assertEqual(metadata.main(), 0)
            self.assertNotIn('owner/a', json.loads(state.read_text())['retries'])

    def test_failed_frontpage_probe_keeps_its_original_retry_deadline(self):
        names = ('owner/a', 'owner/z')
        entries = [{'poc': [f'https://github.com/{name}' for name in names]}]
        deadline = '9999-01-01T00:00:00+00:00'
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({name: [1, '2026-12-19'] for name in names}))
            state.write_text(json.dumps({'cursor': 'owner/a', 'retries': {'owner/a': {
                'attempts': 1, 'after': deadline, 'unverified': True}}}))

            def survey(selected, _client, _archive_ids):
                self.assertEqual(selected, ['owner/a', 'owner/z'])
                return {'owner/z': [2, '2026-12-20']}, set(), {'owner/a'}, set()

            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [{'url': 'https://github.com/owner/a'}],
                                   build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', side_effect=survey), \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                self.assertEqual(metadata.main(), 1)
            self.assertEqual(json.loads(state.read_text())['retries']['owner/a']['after'], deadline)

    def test_due_retry_backlog_is_bounded_and_remains_outstanding(self):
        names = [f'owner/{index:03d}' for index in range(metadata.RETRY_BACKLOG_LIMIT + 50)]
        entries = [{'poc': [f'https://github.com/{name}' for name in names]}]
        retries = {name: {'attempts': 1, 'after': '2000-01-01T00:00:00+00:00',
                          'unverified': True} for name in names}
        for cached in (False, True):
            with self.subTest(cached=cached), tempfile.TemporaryDirectory() as directory:
                cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
                cache.write_text(json.dumps({name: [0, '2026-12-19'] for name in names} if cached else {}))
                state.write_text(json.dumps({'cursor': names[0], 'retries': retries}))
                checked = []

                def survey(selected, _client, _archive_ids):
                    checked.extend(selected)
                    return ({name: [1, '2026-12-20'] for name in selected}, set(), set(), set())

                with patch.multiple(metadata, METADATA=cache, STATE=state), \
                        patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                       build_trending=lambda _: [], build_landed=lambda *args: []), \
                        patch.object(metadata, 'survey', side_effect=survey), \
                        patch.object(metadata.link_health, 'record'), \
                        patch('audit_poc_links.prune_unavailable'), \
                        patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                        patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                    self.assertEqual(metadata.main(), 1)
                self.assertEqual(len(checked), metadata.RETRY_BACKLOG_LIMIT + 1)
                self.assertEqual(len(json.loads(state.read_text())['retries']), 49)

    def test_published_cooldown_recovery_is_bounded(self):
        names = [f'owner/{index:03d}' for index in range(metadata.RETRY_RECOVERY_LIMIT + 5)]
        entries = [{'poc': [f'https://github.com/{name}' for name in names]}]
        retries = {name: {'attempts': 13, 'after': '9999-01-01T00:00:00+00:00',
                          'unverified': True} for name in names}
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({name: [1, '2026-12-19'] for name in names}))
            state.write_text(json.dumps({'cursor': names[0], 'retries': retries}))
            checked = []

            def survey(selected, _client, _archive_ids):
                checked.extend(selected)
                return ({name: [2, '2026-12-20'] for name in selected}, set(), set(), set())

            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', side_effect=survey), \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                self.assertEqual(metadata.main(), 1)
            self.assertEqual(len(checked), metadata.RETRY_RECOVERY_LIMIT)
            self.assertEqual(len(json.loads(state.read_text())['retries']), 5)

    def test_failed_early_probes_rotate_without_postponing_due_retries(self):
        names = [f'owner/{index:03d}' for index in range(metadata.RETRY_RECOVERY_LIMIT * 3)]
        entries = [{'poc': [f'https://github.com/{name}' for name in names]}]
        deadline = '9999-01-01T00:00:00+00:00'
        retries = {name: {'attempts': 2, 'after': deadline, 'unverified': True} for name in names}
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({name: [1, '2026-12-19'] for name in names}))
            state.write_text(json.dumps({'retries': retries}))
            checked = []
            recovering = {'now': False}

            def survey(selected, _client, _archive_ids):
                checked.append(selected)
                if recovering['now']:
                    return {name: [2, '2026-12-20'] for name in selected}, set(), set(), set()
                return {}, set(), set(selected), set()

            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', side_effect=survey), \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                for _ in range(3):
                    self.assertEqual(metadata.main(), 1)
                    saved = json.loads(state.read_text())
                    self.assertEqual({row['after'] for row in saved['retries'].values()}, {deadline})
                self.assertEqual(set().union(*(set(row) for row in checked)), set(names))
                saved['retries'] = {name: {**row, 'after': '2000-01-01T00:00:00+00:00'}
                                    for name, row in saved['retries'].items()}
                state.write_text(json.dumps(saved))
                recovering['now'] = True
                self.assertEqual(metadata.main(), 0)
            self.assertEqual(set(checked[-1]), set(names))

    def test_existing_archived_sources_without_ids_finish_recovery_across_runs(self):
        names = [f'owner/{index:03d}' for index in range(metadata.RETRY_RECOVERY_LIMIT + 5)]
        entries = [{'cve': 'CVE-2026-1234', 'poc': [
            'https://web.archive.org/web/20261220000000/'
            f'https://github.com/{name}/blob/main/poc.py' for name in names]}]
        retries = {name: {'attempts': 1, 'after': '9999-01-01T00:00:00+00:00',
                          'unverified': True} for name in names}
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({name: [1, '2026-12-19'] for name in names}))
            state.write_text(json.dumps({'cursor': names[metadata.RETRY_RECOVERY_LIMIT - 1],
                                         'recovery_cursor': '', 'retries': retries}))
            calls = []

            def survey(selected, _client, archive_ids):
                self.assertEqual(archive_ids, {})
                calls.append(selected)
                return {name: [2, '2026-12-20'] for name in selected}, set(), set(), set()

            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch('releases.load_ledger', return_value={}), \
                    patch('archive_pocs.load_records', return_value={}), \
                    patch.object(metadata, 'survey', side_effect=survey), \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                self.assertEqual(metadata.main(), 0)
                self.assertEqual(set(json.loads(state.read_text())['retries']),
                                 set(names[metadata.RETRY_RECOVERY_LIMIT:]))
                self.assertEqual(json.loads(cache.read_text()), {
                    name: [2, '2026-12-20'] if name in names[:metadata.RETRY_RECOVERY_LIMIT]
                    else [1, '2026-12-19']
                    for name in names})
                self.assertEqual(metadata.main(), 0)
            self.assertEqual(calls, [names[:metadata.RETRY_RECOVERY_LIMIT],
                                     names[metadata.RETRY_RECOVERY_LIMIT:]])
            self.assertEqual(json.loads(state.read_text())['retries'], {})
            self.assertEqual(json.loads(cache.read_text()), {
                name: [2, '2026-12-20'] for name in names})

    def test_public_confirmation_caps_and_respects_publishing_deadline(self):
        cases = ((164, '9999999999', 164),
                 (metadata.PUBLIC_CONFIRM_LIMIT + 5, '9999999999', metadata.PUBLIC_CONFIRM_LIMIT),
                 (metadata.PUBLIC_CONFIRM_LIMIT + 5, '1', 0))
        for size, job_started, expected in cases:
            names = [f'owner/{index:03d}' for index in range(size)]
            entries = [{'poc': [f'https://github.com/{name}' for name in names]}]
            retries = {name: {'attempts': 1, 'after': '2000-01-01T00:00:00+00:00',
                              'unverified': True} for name in names}
            with self.subTest(size=size, job_started=job_started), tempfile.TemporaryDirectory() as directory:
                cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
                cache.write_text(json.dumps({name: [1, '2026-12-19'] for name in names}))
                state.write_text(json.dumps({'retries': retries}))

                def survey(selected, _client, _archive_ids):
                    self.assertEqual(set(selected), set(names))
                    return {}, set(selected), set(), set()

                with patch.multiple(metadata, METADATA=cache, STATE=state, RETRY_BACKLOG_LIMIT=300), \
                        patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                       build_trending=lambda _: [], build_landed=lambda *args: []), \
                        patch.object(metadata, 'survey', side_effect=survey), \
                        patch.object(metadata.link_health, 'survey_urls', return_value=(set(), set())) as public, \
                        patch.object(metadata.link_health, 'record'), \
                        patch('audit_poc_links.prune_unavailable'), \
                        patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test', 'JOB_STARTED': job_started}), \
                        patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                    self.assertEqual(metadata.main(), 1)
                self.assertEqual(sum(len(call.args[0]) for call in public.call_args_list), expected)
                self.assertEqual(set(json.loads(state.read_text())['retries']), set(names))

    def test_public_confirmation_prioritizes_published_gap_over_suppressed_rechecks(self):
        names = ['owner/a', 'owner/b', 'owner/z']
        entries = [{'poc': [f'https://github.com/{name}' for name in names]}]
        retries = {name: {'attempts': 1, 'after': '2000-01-01T00:00:00+00:00',
                          'unverified': False} for name in names[:2]}
        health = {'repositories': {'owner/a': '2026-12-19', 'owner/b': '2026-12-19'}, 'urls': {}}
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({name: [1, '2026-12-19'] for name in names}))
            state.write_text(json.dumps({'retries': retries}))

            def survey(selected, _client, _archive_ids):
                self.assertEqual(set(selected), set(names))
                return {}, set(selected), set(), set()

            with patch.multiple(metadata, METADATA=cache, STATE=state, PUBLIC_CONFIRM_LIMIT=2), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [{'url': 'https://github.com/owner/z'}],
                                   build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', side_effect=survey), \
                    patch.object(metadata.link_health, 'load', return_value=health), \
                    patch.object(metadata.link_health, 'survey_urls', return_value=(set(), set())) as public, \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test', 'JOB_STARTED': '9999999999'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                self.assertEqual(metadata.main(), 1)
            self.assertEqual(public.call_args.args[0],
                             ['https://github.com/owner/z', 'https://github.com/owner/a'])

    def test_confirmed_retry_without_health_state_recovers_during_cooldown(self):
        name, url = 'owner/archived', 'https://github.com/owner/archived'
        entries = [{'poc': [url]}]
        health_state = {'repositories': {}, 'urls': {}}
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({name: [1, '2026-12-19']}))
            state.write_text(json.dumps({'retries': {name: {
                'attempts': 13, 'after': '9999-01-01T00:00:00+00:00', 'unverified': False}}}))
            calls = []

            def survey(selected, _client, _archive_ids):
                self.assertEqual(selected, [name])
                calls.append(selected)
                return {}, {name}, set(), set()

            def record(*, missing=(), healthy=(), **_kwargs):
                for missing_name in missing:
                    health_state['repositories'][missing_name] = '2026-12-20T00:00:00Z'
                for healthy_name in healthy:
                    health_state['repositories'].pop(healthy_name, None)

            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', side_effect=survey), \
                    patch.object(metadata.link_health, 'load', return_value=health_state), \
                    patch.object(metadata.link_health, 'survey_urls',
                                 side_effect=lambda urls, **_kwargs: (set(urls), set())), \
                    patch.object(metadata.link_health, 'record', side_effect=record), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                self.assertEqual(metadata.main(), 0)
            self.assertEqual(calls, [[name]])
            self.assertIn(name, health_state['repositories'])

    def test_retry_checkpoint_survives_each_later_write_failure(self):
        entries = [{'poc': [f'https://github.com/owner/{name}' for name in ('a', 'm', 'z')]}]
        for phase in ('health', 'metadata', 'prune'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
                cache.write_text(json.dumps({f'owner/{name}': [1, '2026-10-21']
                                             for name in ('a', 'm', 'z')}))
                state.write_text('{"cursor":"owner/a","reference_cursor":"saved","retries":{}}')
                frontpage = [{'url': 'https://github.com/owner/a'}]
                failing = [True]
                real_save = metadata.save
                surveyed = []

                def survey(selected, _client, _archive_ids):
                    surveyed.append(selected)
                    if failing[0]:
                        self.assertEqual(selected, ['owner/a', 'owner/m'])
                        return ({'owner/m': [2, '2026-12-20']}, set(), {'owner/a'}, set())
                    return ({name: [3, '2026-12-20'] for name in selected}, set(), set(), set())

                def save(path, payload):
                    if failing[0] and phase == 'metadata' and path == cache:
                        raise OSError('metadata write failed')
                    real_save(path, payload)

                def record(**_kwargs):
                    if failing[0] and phase == 'health':
                        raise OSError('health write failed')

                def prune():
                    if failing[0] and phase == 'prune':
                        raise OSError('prune failed')

                with patch.multiple(metadata, METADATA=cache, STATE=state), \
                        patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                       build_trending=lambda _: frontpage,
                                       build_landed=lambda *args: []), \
                        patch.object(metadata, 'survey', side_effect=survey), \
                        patch.object(metadata, 'save', side_effect=save), \
                        patch.object(metadata.link_health, 'record', side_effect=record), \
                        patch('audit_poc_links.prune_unavailable', side_effect=prune), \
                        patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                        patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                    with self.assertRaises(OSError):
                        metadata.main()
                    saved = json.loads(state.read_text())
                    self.assertTrue(saved['retries']['owner/a']['unverified'])
                    self.assertEqual(saved['reference_cursor'], 'saved')
                    self.assertEqual(saved['cursor'], 'owner/a' if phase == 'health' else 'owner/m')
                    saved['retries']['owner/a']['after'] = '2000-01-01T00:00:00+00:00'
                    state.write_text(json.dumps(saved))
                    frontpage.clear()
                    failing[0] = False
                    self.assertEqual(metadata.main(), 0)
                self.assertIn('owner/a', surveyed[-1])
                self.assertNotIn('owner/a', json.loads(state.read_text())['retries'])

    def test_archive_only_source_reappearing_after_metadata_check_does_not_block(self):
        name = 'owner/reappeared'
        archive = ('https://web.archive.org/web/20261220000000/'
                   'https://github.com/owner/reappeared/blob/main/poc.py')
        self.assertIn(name, metadata.scope([{'poc': [archive]}], {}, [], '', 1)[0])
        published = [[]]
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text('{}')
            state.write_text(json.dumps({'retries': {name: {
                'attempts': 1, 'after': '9999-01-01T00:00:00+00:00', 'unverified': True}}}))
            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (published[0], 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []):
                self.assertEqual(metadata.outstanding_repository_metadata(), set())
                published[0] = [{'poc': [archive]}]
                self.assertEqual(metadata.outstanding_repository_metadata(), set())
                published[0] = [{'poc': [archive, f'https://github.com/{name}']}]
                self.assertEqual(metadata.outstanding_repository_metadata(), {name})

    def test_confirmed_retry_is_due_at_six_hour_boundary(self):
        name = 'owner/disabled'
        start = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)
        row = metadata.confirmed_missing_row(4, start)
        self.assertEqual(row, {'attempts': 4, 'after': '2026-12-20T18:00:00+00:00',
                               'unverified': False})

        class Clock(datetime):
            current = start

            @classmethod
            def now(cls, tz=None):
                return cls.current

        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text('{}')
            state.write_text(json.dumps({'retries': {name: row}}))
            with patch.multiple(metadata, METADATA=cache, STATE=state, datetime=Clock), \
                    patch.multiple(build_site, build_cve_list=lambda _: ([], 0),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch.object(metadata.link_health, 'load', return_value={
                        'repositories': {name: start.isoformat()}, 'urls': {}}), \
                    patch.object(metadata.link_health, 'record'), \
                    patch.object(metadata, 'survey', return_value=({}, set(), set(), set())) as survey, \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '0']):
                Clock.current = start + timedelta(hours=6, seconds=-1)
                self.assertEqual(metadata.main(), 0)
                self.assertEqual(survey.call_args.args[0], [])
                Clock.current = start + timedelta(hours=6)
                self.assertEqual(metadata.main(), 0)
                self.assertEqual(survey.call_args.args[0], [name])

    def test_public_get_keeps_archived_suppression_until_metadata_recovers(self):
        name = 'owner/returned'
        public = f'https://github.com/{name}'
        archive = f'https://web.archive.org/web/20261220000000/{public}/blob/main/poc.py'
        entries = [{'poc': [archive]}]
        health_state = {'repositories': {name: '2026-12-19T00:00:00+00:00'}, 'urls': {}}
        phase = [0]
        with tempfile.TemporaryDirectory() as directory:
            cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
            cache.write_text(json.dumps({name: [1, '2026-12-19']}))

            def survey(selected, _client, _archive_ids):
                self.assertEqual(selected, [name])
                if phase[0] == 0:
                    return {}, {name}, set(), set()
                return {name: [2, '2026-12-20']}, set(), set(), set()

            def record(*, healthy=(), **_kwargs):
                for healthy_name in healthy:
                    health_state['repositories'].pop(healthy_name, None)

            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', side_effect=survey), \
                    patch.object(metadata.link_health, 'load', return_value=health_state), \
                    patch.object(metadata.link_health, 'survey_urls', return_value=(set(), {public})), \
                    patch.object(metadata.link_health, 'record', side_effect=record), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '0']):
                self.assertEqual(metadata.main(), 0)
                self.assertIn(name, health_state['repositories'])
                saved = json.loads(state.read_text())
                self.assertTrue(saved['retries'][name]['unverified'])
                saved['retries'][name]['after'] = '2000-01-01T00:00:00+00:00'
                state.write_text(json.dumps(saved))
                phase[0] = 1
                self.assertEqual(metadata.main(), 0)
            self.assertNotIn(name, health_state['repositories'])
            self.assertNotIn(name, json.loads(state.read_text())['retries'])

    def test_pruning_reconciles_published_retry_with_surviving_archive(self):
        name, other = 'owner/dead', 'owner/z'
        source = f'https://github.com/{name}/blob/main/poc.py'
        archive = f'https://web.archive.org/web/20261220000000/{source}'
        for fallback in (False, True):
            with self.subTest(fallback=fallback), tempfile.TemporaryDirectory() as directory:
                entries = [{'poc': [source]}, {'poc': [f'https://github.com/{other}']}]
                cache, state = Path(directory) / 'metadata.json', Path(directory) / 'state.json'
                cache.write_text(json.dumps({name: [1, '2026-12-19'], other: [1, '2026-12-19']}))
                state.write_text(json.dumps({'cursor': name, 'retries': {name: {
                    'attempts': 1, 'after': '9999-01-01T00:00:00+00:00', 'unverified': True}}}))
                removed = set()

                def survey(selected, _client, _archive_ids):
                    self.assertEqual(selected, [name, other])
                    return {other: [2, '2026-12-20']}, set(), {name}, set()

                def published(_blocked):
                    if removed:
                        surviving = ([{'poc': [archive]}] if fallback else [])
                        return surviving + [entries[1]], 1
                    return entries, 1

                with patch.multiple(metadata, METADATA=cache, STATE=state), \
                        patch.multiple(build_site, build_cve_list=published,
                                       build_trending=lambda _: [], build_landed=lambda *args: []), \
                        patch.object(metadata, 'survey', side_effect=survey), \
                        patch.object(metadata.link_health, 'unavailable', side_effect=lambda url: url in removed), \
                        patch.object(metadata.link_health, 'record'), \
                        patch('audit_poc_links.prune_unavailable', side_effect=lambda: removed.add(source)), \
                        patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test'}), \
                        patch.object(sys, 'argv', ['sync_repo_metadata', '--limit', '1', '--references', '0']):
                    self.assertEqual(metadata.main(), 0)

    def test_optional_artifact_unknown_is_visible_without_blocking_metadata(self):
        entries = [{'poc': ['https://example.org/poc.txt']}]
        with tempfile.TemporaryDirectory() as directory:
            cache, state, summary = (Path(directory) / name for name in ('metadata.json', 'state.json', 'summary'))
            cache.write_text('{}')
            with patch.multiple(metadata, METADATA=cache, STATE=state), \
                    patch.multiple(build_site, build_cve_list=lambda _: (entries, 1),
                                   build_trending=lambda _: [], build_landed=lambda *args: []), \
                    patch.object(metadata, 'survey', return_value=({}, set(), set(), set())), \
                    patch.object(metadata.link_health, 'survey_urls', return_value=(set(), set())), \
                    patch.object(metadata.link_health, 'record'), \
                    patch('audit_poc_links.prune_unavailable'), \
                    patch.dict(metadata.os.environ, {'GITHUB_TOKEN': 'test', 'GITHUB_STEP_SUMMARY': str(summary)}), \
                    patch.object(sys, 'argv', ['sync_repo_metadata', '--references', '1']):
                self.assertEqual(metadata.main(), 0)
            self.assertIn('Artifact URLs: 1 checked, 0 confirmed dead, 1 inconclusive. Unknown links kept.',
                          summary.read_text())

    def test_offline_validation_does_not_depend_on_epss_or_write_outputs(self):
        with patch.multiple(build_site, build_cve_list=lambda blocked: ([], 0),
                            build_repo_meta=lambda entries: {}, build_kev=lambda entries: {},
                            build_nuclei=lambda entries: {}, build_metadata=lambda entries: {},
                            build_trending=lambda blocked: []), \
                patch.object(build_site, 'build_epss', side_effect=RuntimeError('EPSS outage')) as epss, \
                patch.object(build_site, 'write_json') as write, \
                patch.object(sys, 'argv', ['build_site', '--offline']):
            self.assertEqual(build_site.main(), 0)
            epss.assert_not_called()
            write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
