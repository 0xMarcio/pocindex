from __future__ import annotations

import copy
import gzip
import hashlib
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import archive_pocs as archive
import build_site
import releases

URL = 'https://github.com/owner/poc'
CVE = 'CVE-2026-1234'
BLOB = 'c' * 40
RAW_PROOF = {'expected_blobs': [BLOB], 'strict_blobs': True}


def snapshot(url=URL, stamp=None):
    stamp = stamp or datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')
    result = {'url': archive.snapshot_url(url, stamp), 'timestamp': stamp, 'verified_at': archive.now()}
    if archive.pinned_file(url):
        result['blob'] = BLOB
    return result


class BatchResultTests(unittest.TestCase):
    def result(self, outage, *ages, waiting=True):
        """After a batch whose newest snapshots are so many hours old."""
        rows = {}
        for index, age in enumerate(ages):
            url = f'https://github.com/owner/poc-{index}'
            rows[url] = {'original': url, 'snapshot': {**snapshot(url), 'verified_at': archive.after(-age * 3600)}}
        targets = {url: {} for url in rows} | ({URL: {}} if waiting else {})
        with patch('sys.stdout', new_callable=io.StringIO) as output:
            return archive.batch_result(targets, rows, outage), output.getvalue().split('::')[1:2]

    def test_an_outage_is_a_warning_and_three_days_without_a_snapshot_an_error(self):
        self.assertEqual(self.result(False, 1), (0, []))
        self.assertEqual(self.result(True, 1), (0, ['warning']))
        self.assertEqual(self.result(True, 90, 71), (0, ['warning']))
        self.assertEqual(self.result(False, 90, 73), (1, ['error']))
        self.assertEqual(self.result(True, 73)[0], 1)

    def test_the_three_days_start_again_when_a_pause_ends(self):
        for hours, code in ((1, 0), (71, 0), (73, 1)):
            with self.subTest(hours=hours), \
                    patch.dict(archive.os.environ, {'POCINDEX_CAPTURE_PAUSED_UNTIL': archive.after(-hours * 3600)}):
                self.assertEqual(self.result(True, 96)[0], code)

    def test_nothing_waiting_or_nothing_saved_yet_is_no_standstill(self):
        self.assertEqual(self.result(False, 90, waiting=False), (0, []))
        self.assertEqual(self.result(False), (0, []))


class ArchiveTests(unittest.TestCase):
    def test_sha256_pinned_source_keeps_its_blob_proof(self):
        revision, blob = 'a' * 64, 'b' * 64
        raw = f'https://raw.githubusercontent.com/owner/poc/{revision}/poc.py'
        self.assertEqual(archive.pinned_file_parts(raw), ('owner/poc', revision, 'poc.py'))
        self.assertEqual(archive.exact_blob({'expected_blobs': [blob], 'strict_blobs': True}), blob)
        rows = [{'url': f'{URL}/blob/{revision}/poc.py', 'cve': CVE,
                 'sha': revision, 'commit_verified': True, 'history_blobs': {'poc.py': blob}}]
        targets = archive.pinned_release_targets(rows, {}, {})
        self.assertEqual(archive.exact_blob(targets[raw]), blob)

    def setUp(self):
        # Here main() ends with 1 when the batch met an outage. What a workflow
        # makes of that is tested in BatchResultTests.
        self.enterContext(patch.object(archive, 'batch_result', side_effect=lambda targets, rows, outage: int(outage)))
        self.enterContext(patch('build_site.METADATA_INPUT', Path('no-metadata')))
        self.target = {'original': URL, 'cves': [CVE], 'priority': archive.now()}
        self.rows = {}
        self.client = MagicMock()
        self.client.lookup.return_value = None
        self.client.submit.return_value = {'job_id': 'pending-123'}
        self.dead = MagicMock(return_value=False)

        def unavailable(url):
            if url.startswith('https://web.archive.org/') and self.dead.side_effect is None:
                return False
            return self.dead(url)

        p = patch.object(archive.link_health, 'unavailable', side_effect=unavailable)
        p.start()
        self.addCleanup(p.stop)

    def test_temporary_archive_pause_expires_and_leaves_offline_commands_available(self):
        for flags, value, paused in ((['--capture'], '2099-12-31T23:59:59Z', True),
                                     (['--lookup-pages'], '2099-12-31T23:59:59Z', True),
                                     (['--files-only'], '2099-12-31T23:59:59Z', True),
                                     ([], '2099-12-31T23:59:59Z', True),
                                     (['--capture'], '2000-01-01T00:00:00Z', False),
                                     (['--lookup-pages'], '2000-01-01T00:00:00Z', False),
                                     (['--capture'], '', False),
                                     (['--stats'], '2099-12-31T23:59:59Z', False),
                                     (['--merge-from', '/unused'], '2099-12-31T23:59:59Z', False),
                                     (['--stats'], 'invalid', False),
                                     (['--merge-from', '/unused'], 'invalid', False)):
            with self.subTest(flags=flags, value=value), \
                    patch.dict(archive.os.environ, {'POCINDEX_CAPTURE_PAUSED_UNTIL': value}), \
                    patch.object(archive, 'load_records', side_effect=RuntimeError('worker started')) as load, \
                    patch.object(sys, 'argv', ['archive_pocs', *flags]):
                if paused:
                    self.assertEqual(archive.main(), 0)
                    load.assert_not_called()
                else:
                    with self.assertRaisesRegex(RuntimeError, 'worker started'):
                        archive.main()

    def test_invalid_capture_pause_cannot_silently_resume_submissions(self):
        for value in ('not-a-date', '2099-12-31T23:59:59'):
            with self.subTest(value=value), \
                    patch.dict(archive.os.environ, {'POCINDEX_CAPTURE_PAUSED_UNTIL': value}), \
                    patch.object(archive, 'load_records') as load, \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture']), \
                    patch('sys.stderr', new_callable=io.StringIO):
                with self.assertRaises(SystemExit) as caught:
                    archive.main()
                self.assertEqual(caught.exception.code, 2)
                load.assert_not_called()

    def test_inventory_limits_cve_year_and_preserves_source_paths(self):
        ledger = {
            'old': {'url': URL + '-old', 'cve': 'CVE-2025-1234'},
            'old-released-now': {'url': URL + '-old-released-now', 'cve': 'CVE-2022-22965',
                                 'created': archive.now()},
            'new': {'url': URL, 'cve': CVE, 'head': 'b' * 40, 'sha': 'a' * 40,
                    'commit_verified': True, 'paths': ['wrong.py'], 'history_paths': ['PoC x.py']},
            'future': {'url': URL, 'cve': 'CVE-2027-4567'},
            'bad': {'url': URL + '-blocked', 'cve': CVE},
            'excluded': {'url': URL + '-excluded', 'cve': CVE},
            'withdrawn': {'url': URL + '-withdrawn', 'cve': CVE, 'gone': '2026-01-01'},
        }
        with patch.object(releases, 'load_ledger', return_value=ledger), \
                patch.object(build_site, 'load_blacklist', return_value={'owner/poc-blocked'}), \
                patch.object(build_site, 'load_source_exclusions', return_value={(CVE, 'owner/poc-excluded')}):
            result = archive.inventory()
        self.assertEqual(len(result), 3)
        self.assertEqual(set(result[URL]['cves']), {CVE, 'CVE-2027-4567'})
        self.assertIn('CVE-2022-22965', result[URL + '-old-released-now']['cves'])
        raw = next(v for v in result.values() if v.get('parent'))
        self.assertTrue(raw['original'].endswith('/' + 'a' * 40 + '/PoC%20x.py'))

    def test_canonical_old_release_is_not_queued_from_a_later_copy(self):
        old = {'url': URL, 'cve': 'CVE-2025-1234', 'released': '2025-12-01T00:00:00Z',
               'created': '2026-11-01T00:00:00Z', 'copy': 'another artifact'}
        with patch.object(releases, 'load_ledger', return_value={'old': old}):
            self.assertEqual(archive.eligible_ledger(), [])

    def test_old_reviewed_primary_enters_inventory_without_opening_historical_repos(self):
        old_cve = 'CVE-2025-1234'
        other_cve = 'CVE-2024-1234'
        revision = 'a' * 40
        primary = f'{URL}/blob/{revision}/poc.py'
        companion = f'{URL}/blob/{revision}/helper.py'
        unrelated = f'{URL}/blob/{revision}/other.py'
        unavailable = f'{URL}/blob/{revision}/unavailable.py'
        withdrawn = f'{URL}/blob/{revision}/withdrawn.py'
        reviews = [
            {'cve': old_cve, 'repository': 'owner/poc', 'revision': revision,
             'path': path, 'sha256': 'b' * 64, 'id': path,
             **({'companion_only': True} if path == 'helper.py' else {})}
            for path in ('poc.py', 'helper.py', 'unavailable.py', 'withdrawn.py')
        ]
        urls = (primary, companion, unrelated, unavailable, withdrawn, URL,
                f'https://github.com/other/poc/blob/{revision}/poc.py')
        ledger = {str(i): {'url': url, 'cve': old_cve,
                           'released': '2025-12-01T00:00:00Z',
                           **({'sha': 'd' * 40, 'commit_verified': True,
                               'history_paths': ['poc.py', 'helper.py']} if url == primary else {}),
                           **({'gone': '2026-01-01', 'gone_reason': 'unavailable'}
                              if url == withdrawn else {})}
                  for i, url in enumerate(urls)}
        ledger['other-cve'] = {'url': primary, 'cve': other_cve,
                               'released': '2024-12-01T00:00:00Z'}
        with patch.object(releases, 'load_ledger', return_value=ledger), \
                patch('source_artifacts.load_reviews', return_value=reviews), \
                patch.object(archive.link_health, 'unavailable',
                             side_effect=lambda url: url == unavailable), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'load_raw_oids', return_value={}):
            eligible = archive.eligible_ledger()
            self.assertEqual({(row['cve'], row['url']) for row in eligible}, {(old_cve, primary)})
            result = archive.inventory()
            raw = f'https://raw.githubusercontent.com/owner/poc/{revision}/poc.py'
            self.assertEqual(set(result), {primary, raw})
            self.assertTrue(result[primary]['reviewed_primary'])
            self.assertNotIn(raw, archive.select_targets(result, {}, capture=True))

            manifest = {primary: {'complete': True, 'scan_version': 6, 'repository': 'owner/poc',
                                  'revision': revision,
                                  'files': [{'path': 'poc.py', 'oid': BLOB, 'cves': [old_cve]},
                                            {'path': 'helper.py', 'oid': 'e' * 40, 'cves': [old_cve]}]}}
            with patch.object(archive, 'load_source_manifests', return_value=manifest):
                result = archive.inventory()
            helper = f'https://raw.githubusercontent.com/owner/poc/{revision}/helper.py'
            self.assertEqual(set(result), {primary, raw, helper})
            self.assertEqual(archive.exact_blob(result[raw]), BLOB)
            self.assertTrue(result[raw]['reviewed_primary'])
            self.assertEqual(archive.exact_blob(result[helper]), 'e' * 40)
            self.assertNotIn('reviewed_primary', result[helper])
            self.assertEqual(result[helper]['parent'], primary)
            self.assertIn(raw, archive.select_targets(result, {}, capture=True))
            self.assertIn(helper, archive.select_targets(result, {}, capture=True))

    def test_old_unavailable_reviewed_primary_remains_an_archive_fallback(self):
        old_cve = 'CVE-2025-1234'
        revision = 'a' * 40
        unavailable = f'{URL}/blob/{revision}/poc.py'
        withdrawn = f'{URL}/blob/{revision}/withdrawn.py'
        reviews = [
            {'cve': old_cve, 'repository': 'owner/poc', 'revision': revision,
             'path': path, 'sha256': 'b' * 64, 'id': path}
            for path in ('poc.py', 'withdrawn.py')
        ]
        ledger = {
            'unavailable': {'url': unavailable, 'cve': old_cve, 'released': '2025-12-01T00:00:00Z',
                            'gone': '2026-01-01T00:00:00Z', 'gone_reason': 'unavailable'},
            'withdrawn': {'url': withdrawn, 'cve': old_cve, 'released': '2025-12-01T00:00:00Z',
                          'gone': '2026-01-01T00:00:00Z', 'gone_reason': 'withdrawn'},
        }
        records = {url: {'original': url, 'cves': [old_cve], 'snapshot': snapshot(url)}
                   for url in (unavailable, withdrawn)}
        self.dead.return_value = True
        with patch.object(releases, 'load_ledger', return_value=ledger), \
                patch('source_artifacts.load_reviews', return_value=reviews), \
                patch.object(build_site, 'load_blacklist', return_value=set()), \
                patch.object(build_site, 'load_source_exclusions', return_value=set()), \
                patch.object(build_site, 'load_reference_exclusions', return_value=set()), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'load_raw_oids', return_value={}), \
                patch.object(archive, 'scoped_source_exclusions', return_value={}):
            self.assertEqual(archive.eligible_ledger(), [])
            self.assertEqual([row['url'] for row in archive.eligible_ledger(
                include_unavailable_reviewed=True)], [unavailable])
            self.assertEqual(archive.archived_fallbacks(records)[old_cve],
                             [('poc', records[unavailable]['snapshot']['url'])])

    def test_reviewed_pinned_parent_uses_only_exact_root_manifest_file_proof(self):
        old_cve, other_cve = 'CVE-2024-27198', 'CVE-2024-9999'
        revision = 'a' * 40
        parent = f'{URL}/blob/{revision}/poc.py'
        raw = f'https://raw.githubusercontent.com/owner/poc/{revision}/poc.py'
        reviews = [{'cve': old_cve, 'repository': 'owner/poc', 'revision': revision,
                    'path': 'poc.py', 'sha256': 'b' * 64, 'id': 'reviewed'}]
        manifest = {URL: {'complete': True, 'scan_version': 6, 'repository': 'Owner/PoC',
                          'revision': revision, 'files': [
                              {'path': 'poc.py', 'oid': BLOB, 'cves': [old_cve, other_cve]}]}}
        ledger = {'reviewed': {'url': parent, 'cve': old_cve,
                               'released': '2024-03-05T16:50:19Z'}}
        with patch.object(releases, 'load_ledger', return_value=ledger), \
                patch('source_artifacts.load_reviews', return_value=reviews), \
                patch.object(archive, 'load_source_manifests', return_value=manifest), \
                patch.object(archive, 'load_raw_oids', return_value={}):
            self.assertEqual({row['url'] for row in archive.eligible_ledger()}, {parent})
            targets = archive.inventory()
            self.assertEqual(set(targets), {parent, raw})
            self.assertEqual(archive.exact_blob(targets[raw]), BLOB)
            self.assertIn(raw, archive.select_targets(targets, {}, capture=True))
            selection = archive.source_selection({'original': raw, 'cves': [old_cve, other_cve]},
                                                 parent, manifest, {})
            self.assertEqual(selection['cves'], [old_cve])
            self.assertEqual(selection['oid'], BLOB)
            self.assertEqual(archive.source_selection({'original': raw, 'cves': [old_cve]},
                                                      parent, manifest, {raw: 'd' * 40}), {})
            manifest[URL]['revision'] = 'd' * 40
            self.assertIsNone(archive.source_selection({'original': raw, 'cves': [old_cve]},
                                                        parent, manifest, {}))
            manifest[URL]['revision'] = revision
            manifest[URL]['files'][0]['cves'] = [other_cve]
            self.assertIsNone(archive.source_selection({'original': raw, 'cves': [old_cve, other_cve]},
                                                        parent, manifest, {}))

    def test_scoped_revision_exclusion_skips_pinned_pages_and_raw_targets(self):
        excluded_revision, other_revision = 'a' * 40, 'b' * 40
        page = URL + '/blob/' + excluded_revision + '/poc.py'
        raw = 'https://raw.githubusercontent.com/owner/poc/' + excluded_revision + '/poc.py'
        allowed = URL + '/tree/' + other_revision + '/poc'
        scoped = {('owner/poc', excluded_revision): {CVE}}
        ledger = {str(i): {'url': url, 'cve': CVE} for i, url in enumerate((page, raw, allowed, URL))}
        with patch.object(releases, 'load_ledger', return_value=ledger), \
                patch.object(archive, 'scoped_source_exclusions', return_value=scoped):
            self.assertEqual({row['url'] for row in archive.eligible_ledger()}, {allowed, URL})

        parent = {'url': URL, 'cve': CVE, 'sha': excluded_revision, 'commit_verified': True,
                  'history_paths': ['poc.py'], 'history_blobs': {'poc.py': BLOB}}
        manifest = {URL: {'scan_version': 6, 'repository': 'owner/poc', 'revision': excluded_revision,
                          'files': [{'path': 'poc.py', 'oid': BLOB, 'cves': [CVE]}]}}
        with patch.object(archive, 'eligible_ledger', return_value=[parent]), \
                patch.object(archive, 'load_source_manifests', return_value=manifest), \
                patch.object(archive, 'load_raw_oids', return_value={}), \
                patch.object(archive, 'scoped_source_exclusions', return_value=scoped):
            self.assertEqual(set(archive.inventory()), {URL})

    def test_pending_raw_capture_is_not_resumed_after_revision_exclusion(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        scoped = {('owner/poc', 'a' * 40): {CVE}}
        with tempfile.TemporaryDirectory() as directory:
            archive.save_records({raw: {'original': raw, 'parent': URL, 'cves': [CVE],
                                        'lookup_required': True}}, {raw}, Path(directory))
            with patch.object(archive, 'inventory', return_value={URL: self.target}), \
                    patch.object(archive, 'eligible_ledger', return_value=[{'url': URL, 'cve': CVE}]), \
                    patch.object(archive, 'load_source_manifests', return_value={}), \
                    patch.object(archive, 'load_raw_oids', return_value={}), \
                    patch.object(archive, 'scoped_source_exclusions', return_value=scoped), \
                    patch.object(sys, 'argv', ['archive_pocs', '--stats', '--directory', directory]), \
                    patch('sys.stdout', new_callable=io.StringIO) as output:
                self.assertEqual(archive.main(), 0)
            self.assertEqual(json.loads(output.getvalue())['targets'], 1)

    def test_scoped_parent_revision_cannot_reappear_through_archives(self):
        excluded_revision = 'a' * 40
        page = URL + '/blob/' + excluded_revision + '/poc.py'
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'b' * 40 + '/poc.py'
        scoped = {('owner/poc', excluded_revision): {CVE}}
        ledger = [{'url': page, 'cve': CVE, 'released': '2026-12-01T00:00:00Z',
                   'gone_reason': 'unavailable', 'field': 'poc'}]
        rows = {page: {'original': page, 'cves': [CVE], 'snapshot': snapshot(page)},
                raw: {'original': raw, 'parent': page, 'cves': [CVE], 'snapshot': snapshot(raw), **RAW_PROOF}}
        with patch.object(archive, 'scoped_source_exclusions', return_value=scoped), \
                patch.object(archive, 'load_raw_oids', return_value={}), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'eligible_ledger', return_value=ledger):
            self.assertEqual(archive.published_snapshots(rows, {page}, manifests={}, release_rows=ledger), {})
            self.assertFalse(archive.archived_fallbacks(rows).get(CVE))

    def test_copy_capture_uses_its_own_introduction_not_the_canonical_date(self):
        copy = {'url': URL, 'cve': CVE, 'released': '2026-10-23T00:00:00Z',
                'created': '2026-10-27T04:07:00Z', 'copy': 'another artifact'}
        bounds = archive.release_bounds([copy])
        self.assertEqual(bounds[URL][CVE], '20261027040200')
        old = snapshot(stamp='20261027035000')
        published = archive.published_snapshots({URL: {'original': URL, 'cves': [CVE], 'snapshot': old}},
                                                {URL}, manifests={}, release_rows=[copy])
        self.assertEqual(published, {})

    def test_shared_url_keeps_earliest_capture_bound_and_recaptures_for_later_cve(self):
        other = 'CVE-2026-5678'
        ledger = [{'url': URL, 'cve': CVE, 'created': '2026-10-01T00:00:00Z'},
                  {'url': URL, 'cve': other, 'created': '2026-12-11T00:00:00Z'}]
        manifest = {URL: {'scan_version': 3, 'repository': 'owner/poc', 'revision': 'a' * 40,
                          'files': [{'path': 'later.py', 'oid': 'b' * 40, 'cves': [other]}]}}
        with patch.object(archive, 'eligible_ledger', return_value=ledger), \
                patch.object(archive, 'load_source_manifests', return_value=manifest):
            targets = archive.inventory()
        parent = targets[URL]
        raw = next(row for row in targets.values() if row.get('parent'))
        self.assertEqual(parent['not_before'], '2026-10-01T00:00:00Z')
        self.assertEqual(parent['recapture_after'], '2026-12-11T00:00:00Z')
        self.assertEqual(raw['not_before'], '2026-12-11T00:00:00Z')
        self.assertEqual(raw['recapture_after'], '2026-12-11T00:00:00Z')
        old = {'original': URL, 'snapshot': snapshot(stamp='20261115000000'),
               'recapture_after': '2026-10-01T00:00:00Z', 'next_check_at': archive.after(30 * 86400)}
        self.assertEqual(archive.select_targets({URL: parent}, {URL: old}, capture=True), [URL])
        self.assertTrue(archive.valid_snapshot({'original': URL, 'snapshot': old['snapshot']}))

    def test_pending_replacement_repository_cannot_inherit_the_previous_archive(self):
        created = '2026-11-09T04:04:23Z'
        ledger = [{'url': URL, 'cve': CVE, 'pending': True, 'released': None,
                   'created': created, 'repo': 1450917666}]
        with patch.object(archive, 'eligible_ledger', return_value=ledger), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'load_raw_oids', return_value={}):
            target = archive.inventory()[URL]
        self.assertEqual(target['not_before'], created)
        old = {'original': URL, 'cves': [CVE], 'repo_id': '1442778556',
               'snapshot': snapshot(stamp='20261110000000'),
               'next_check_at': archive.after(30 * 86400)}
        self.assertEqual(archive.select_targets({URL: target}, {URL: old}, capture=True), [URL])
        self.assertEqual(archive.published_snapshots({URL: old}, {URL}, manifests={},
                                                     release_rows=ledger, raw_oids={}), {})
        unavailable = [{**ledger[0], 'gone_reason': 'unavailable'}]
        with patch.object(archive, 'eligible_ledger', return_value=unavailable), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'load_raw_oids', return_value={}):
            self.assertFalse(archive.archived_fallbacks({URL: old}).get(CVE))
        rows = {URL: copy.deepcopy(old)}
        archive.process(URL, target, rows, self.client, capture=True)
        self.assertEqual(rows[URL]['repository_replaced'], '1442778556')
        self.client.submit.assert_called_once_with(URL, retry=True)

    def test_replacement_repository_cannot_inherit_old_raw_attachments_or_fallbacks(self):
        created = '2026-11-09T04:04:23Z'
        ledger = [{'url': URL, 'cve': CVE, 'pending': True, 'released': None,
                   'created': created, 'repo': 1450917666}]
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        rows = {
            URL: {'original': URL, 'cves': [CVE], 'repo_id': '1442778556',
                  'snapshot': snapshot(stamp='20261109040100')},
            raw: {'original': raw, 'parent': URL, 'parents': {URL: URL}, 'cves': [CVE],
                  **RAW_PROOF, 'snapshot': snapshot(raw, '20261109040200')},
        }
        self.assertEqual(archive.published_snapshots(
            rows, {URL}, manifests={}, release_rows=ledger, raw_oids={}), {})

        target = {'original': URL, 'cves': [CVE], 'priority': '', 'repo_id': '1450917666',
                  'not_before': created, 'recapture_after': created}
        archive.process(URL, target, rows, self.client, capture=True)
        self.assertEqual(rows[URL]['repository_replaced'], '1442778556')
        self.assertEqual(archive.published_snapshots(
            rows, {URL}, manifests={}, release_rows=ledger, raw_oids={}), {})

        unavailable = [{**ledger[0], 'gone_reason': 'unavailable'}]
        self.dead.return_value = True
        with patch.object(archive, 'eligible_ledger', return_value=unavailable), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'load_raw_oids', return_value={}):
            self.assertFalse(archive.archived_fallbacks(rows).get(CVE))

    def test_replacement_marker_clears_only_for_a_current_new_repository_capture(self):
        old = snapshot(stamp='20261110000000')
        row = {'original': URL, 'cves': [CVE], 'repo_id': '1450917666',
               'repository_replaced': '1442778556', 'not_before': '2026-11-09T04:04:23Z',
               'recapture_after': '2026-11-12T00:00:00Z', 'snapshot': old,
               'candidate': copy.deepcopy(old)}
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.verify_candidate(row)
        self.assertEqual(row['repository_replaced'], '1442778556')
        self.assertEqual(archive.best_snapshot(row)['url'], old['url'])
        self.assertEqual(archive.publishable_snapshots(row), [])

        current = snapshot(stamp='20261113000000')
        row['candidate'] = current
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.verify_candidate(row)
        self.assertNotIn('repository_replaced', row)
        self.assertEqual(archive.verified_snapshots(row), [current])
        self.assertEqual(archive.best_publishable_snapshot(row), current)

    def test_undated_shared_cve_keeps_old_capture_eligible(self):
        other = 'CVE-2026-5678'
        ledger = [{'url': URL, 'cve': CVE, 'created': '2026-10-24T00:00:00Z'},
                  {'url': URL, 'cve': other, 'pending': True, 'released': None}]
        with patch.object(archive, 'eligible_ledger', return_value=ledger), \
                patch.object(archive, 'load_source_manifests', return_value={}):
            target = archive.inventory()[URL]
        self.assertNotIn('not_before', target)
        self.assertEqual(target['recapture_after'], '2026-10-24T00:00:00Z')
        old = snapshot(stamp='20261023000000')
        result = archive.published_snapshots({URL: {'original': URL, 'cves': [CVE, other], 'snapshot': old}},
                                             {URL}, manifests={}, release_rows=ledger)
        self.assertEqual(result[URL]['cves'], [other])

    def test_snapshot_validation_rejects_fake_hosts_invalid_dates_and_private_urls(self):
        good = snapshot()
        self.assertTrue(archive.valid_snapshot({'snapshot': good}))
        for url in ('http://localhost/a', 'http://127.0.0.1/a', 'http://169.254.169.254/a',
                    'https://user:password@example.com/a', 'javascript:alert(1)', 'https://host.internal/a'):
            self.assertFalse(archive.public_url(url), url)
        for bad in ({**good, 'url': good['url'].replace('web.archive.org', 'web.archive.org.evil.example')},
                    {**good, 'timestamp': '20260231000000'}, {**good, 'verified_at': ''}):
            self.assertFalse(archive.valid_snapshot({'snapshot': bad}))

    def test_first_observation_does_not_disqualify_older_public_captures(self):
        ledger = [{'url': URL, 'cve': CVE, 'seen': '2026-10-21T12:00:00Z'},
                  {'url': URL + '-dated', 'cve': CVE, 'seen': '2026-10-21T12:00:00Z',
                   'source': '2026-05-13'}]
        with patch.object(archive, 'eligible_ledger', return_value=ledger):
            result = archive.inventory()
        self.assertNotIn('not_before', result[URL])
        self.assertEqual(result[URL + '-dated']['not_before'], '2026-05-13T00:00:00Z')

    def test_pinned_file_urls_preserve_bytes_without_additional_github_queries(self):
        parent = URL + '/blob/' + 'b' * 40 + '/path/PoC%20file.py#example'
        with patch.object(archive, 'eligible_ledger', return_value=[{'url': parent, 'cve': CVE}]):
            result = archive.inventory()
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'b' * 40 + '/path/PoC%20file.py'
        self.assertEqual(result[raw]['parent'], archive.identity(parent))
        self.assertEqual(result[raw]['parent_original'], parent)

    def test_pinned_links_reassociate_their_existing_exact_raw_captures(self):
        cases = [
            ('CVE-2026-137827',
             URL + '/blob/' + 'a' * 40 + '/poc_h2_race.py', 'poc_h2_race.py'),
            ('CVE-2026-143466',
             URL.replace('owner/poc', 'Owner/PoC') + '/blob/' + 'a' * 40
             + '/CVE-2026-143466/CVE-2026-143466-ubuntu.c',
             'CVE-2026-143466/CVE-2026-143466-ubuntu.c'),
        ]
        for cve, parent, path in cases:
            with self.subTest(cve=cve):
                raw = f'https://raw.githubusercontent.com/owner/poc/{"a" * 40}/{path}'
                row = {'original': raw, 'parent': URL, 'parents': {URL: URL}, 'cves': [cve],
                       **RAW_PROOF, 'snapshot': snapshot(raw)}
                release = {'url': parent, 'cve': cve, 'created': '2026-12-01T00:00:00Z',
                           'repo': 123, 'history_blobs': {path: 'd' * 40}}
                manifest = {archive.identity(parent): {
                    'complete': True, 'scan_version': 6, 'repository': 'owner/poc',
                    'revision': 'a' * 40,
                    'files': [{'path': path, 'oid': BLOB, 'cves': [cve]}],
                }}
                self.assertNotIn(parent, archive.published_snapshots(
                    {archive.identity(raw): row}, {archive.identity(parent)}, manifests={},
                    release_rows=[release], raw_oids={}))
                raw_oids = {archive.identity(raw): BLOB} if cve == cases[0][0] else {}
                published = archive.published_snapshots(
                    {archive.identity(raw): row}, {archive.identity(parent)}, manifests=manifest,
                    release_rows=[release], raw_oids=raw_oids)
                self.assertEqual(published[parent]['files'][0]['original'], raw)
                self.assertEqual(published[parent]['files'][0]['cves'], [cve])
                self.dead.return_value = True
                with patch.object(archive, 'eligible_ledger', return_value=[release]), \
                        patch.object(archive, 'load_source_manifests', return_value=manifest), \
                        patch.object(archive, 'load_raw_oids', return_value=raw_oids):
                    fallback = archive.archived_fallbacks({archive.identity(raw): row})
                self.assertEqual(fallback[cve], [('poc', row['snapshot']['url'])])

    def test_lookup_rejects_capture_of_a_different_url(self):
        client = archive.Client()
        snap = snapshot(URL + '-other')
        response = {'archived_snapshots': {'closest': {**snap, 'status': '200', 'available': True}}}
        with patch.object(client, 'json', return_value=response):
            self.assertIsNone(client.lookup(URL))

    def test_existing_capture_is_verified_without_resubmission(self):
        self.client.lookup.return_value = snapshot()
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.process(URL, self.target, self.rows, self.client, capture=False)
        self.assertTrue(archive.valid_snapshot(self.rows[URL]))
        self.client.submit.assert_not_called()

    def test_pending_job_is_checkpointed_and_polled_without_duplicate_submission(self):
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.assertEqual(self.rows[URL]['job_id'], 'pending-123')
        self.client.status.return_value = {'status': 'pending'}
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.client.submit.assert_called_once()
        self.client.lookup.assert_called_once_with(URL)
        self.assertEqual(self.rows[URL]['attempts'], 1)

    def test_old_pending_jobs_poll_less_often_without_resubmitting(self):
        moment = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)
        def stamp(seconds=0):
            return (moment + timedelta(seconds=seconds)).strftime('%Y-%m-%dT%H:%M:%SZ')
        self.client.status.return_value = {'status': 'pending'}
        with patch.object(archive, 'now', return_value=stamp()), \
                patch.object(archive, 'after', side_effect=stamp):
            for age, delay in ((0, 10), (299, 10), (300, 60), (3500, 60)):
                with self.subTest(age=age):
                    self.rows[URL] = {**self.target, 'job_id': 'pending-job', 'submitted_at': stamp(-age)}
                    archive.process(URL, self.target, self.rows, self.client, capture=True)
                    self.assertEqual(self.rows[URL]['next_check_at'], stamp(delay))
                    self.assertEqual(self.rows[URL]['job_id'], 'pending-job')
                    self.assertEqual(self.rows[URL]['status'], 'pending')
        self.client.submit.assert_not_called()
        self.client.lookup.assert_not_called()

    def test_submission_budget_is_saved_before_the_network_request(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            def interrupted(*args, **kwargs):
                row = archive.load_records(path)[URL]
                self.assertEqual(row['submissions']['count'], 1)
                self.assertTrue(row['submitted_at'])
                self.assertTrue(row['lookup_required'])
                raise KeyboardInterrupt()
            self.client.submit.side_effect = interrupted
            with self.assertRaises(KeyboardInterrupt):
                archive.process(URL, self.target, self.rows, self.client, capture=True, directory=path)
            self.assertEqual(archive.load_records(path)[URL]['submissions']['count'], 1)

    def test_success_requires_replay_verification(self):
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        snap = snapshot()
        self.client.status.return_value = {'status': 'success', 'timestamp': snap['timestamp'], 'original_url': URL}
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.assertEqual(self.rows[URL]['status'], 'available')
        self.assertNotIn('job_id', self.rows[URL])
        self.assertEqual(archive.published_snapshots(self.rows, manifests={})[URL]['url'], snap['url'])

    def test_refused_submission_restores_budget_but_timeout_requires_recovery(self):
        for reason in ('transport-ConnectionRefusedError', 'transport-TimeoutError'):
            with self.subTest(reason=reason):
                rows = {URL: {**self.target, 'attempts': 6}}
                self.client.submit.side_effect = archive.ArchiveError(reason)
                with self.assertRaises(archive.ArchiveError):
                    archive.process(URL, self.target, rows, self.client, capture=True)
                row = rows[URL]
                self.assertEqual(row['attempts'], 6)
                self.assertLessEqual(row['next_check_at'], archive.after(3600))
                self.assertEqual(row['submissions']['count'], int(reason.endswith('TimeoutError')))
                self.assertEqual(bool(row.get('lookup_required')), reason.endswith('TimeoutError'))

    def test_uncertain_raw_submission_is_looked_up_before_retry(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        target = {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}
        self.rows[raw] = {**target, 'lookup_required': True}
        self.client.lookup.return_value = snapshot(raw)
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.process(raw, target, self.rows, self.client, capture=True)
        self.client.lookup.assert_called_once_with(raw)
        self.client.submit.assert_not_called()
        self.assertTrue(archive.valid_snapshot(self.rows[raw]))
        self.assertNotIn('lookup_required', self.rows[raw])

    def test_candidate_expiry_uses_observation_age_not_capture_date(self):
        for age, expired in ((0, False), (-49 * 3600, True)):
            with self.subTest(age=age):
                row = {**self.target, 'candidate': snapshot(stamp='20260101000000'),
                       'candidate_seen_at': archive.after(age), 'verify_attempts': 3, 'missing_replays': 2}
                with patch.object(archive, 'verify_snapshot', side_effect=archive.ArchiveError('replay-http-404')):
                    with self.assertRaises(archive.ArchiveError):
                        archive.verify_candidate(row)
                self.assertEqual('candidate' not in row, expired)
                self.assertEqual(bool(row.get('lookup_required')), expired)
                self.assertNotIn('bad_capture', row)

    def test_replay_service_failures_do_not_expire_a_candidate(self):
        row = {**self.target, 'candidate': snapshot(stamp='20260101000000'),
               'candidate_seen_at': archive.after(-49 * 3600)}
        for attempt, reason in enumerate(('replay-ConnectionRefusedError', 'replay-TimeoutError', 'replay-http-429', 'replay-http-502'), 1):
            with self.subTest(reason=reason), patch.object(archive, 'after', side_effect=lambda seconds: str(seconds)), \
                    patch.object(archive, 'verify_snapshot', side_effect=archive.ArchiveError(reason)):
                with self.assertRaises(archive.ArchiveError):
                    archive.verify_candidate(row)
                self.assertEqual(row['next_check_at'], str(60 * 2 ** (attempt - 1)))
                self.assertEqual(row.get('missing_replays', 0), 0)
                self.assertIn('candidate', row)
        with patch.object(archive, 'verify_snapshot', side_effect=archive.ArchiveError('replay-http-404')):
            with self.assertRaises(archive.ArchiveError):
                archive.verify_candidate(row)
        self.assertEqual(row['missing_replays'], 1)
        self.assertIn('candidate', row)
        self.assertNotIn('lookup_required', row)
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.verify_candidate(row)
        self.assertTrue(archive.valid_snapshot(row))
        self.assertNotIn('missing_replays', row)

    def test_uncertain_submission_does_not_loop_on_an_invalid_existing_capture(self):
        target = {**self.target, 'not_before': archive.now()}
        self.rows[URL] = {**target, 'lookup_required': True}
        self.client.lookup.return_value = snapshot(stamp='20260101000000')
        archive.process(URL, target, self.rows, self.client, capture=True)
        self.assertNotIn('lookup_required', self.rows[URL])
        archive.process(URL, target, self.rows, self.client, capture=True)
        self.client.lookup.assert_called_once()
        self.client.submit.assert_called_once_with(URL, retry=True)

    def test_rediscovered_expired_capture_cannot_restart_verification_forever(self):
        snap = snapshot()
        self.rows[URL] = {**self.target, 'lookup_required': True, 'expired_capture': snap['timestamp']}
        self.client.lookup.return_value = snap
        with patch.object(archive, 'verify_snapshot') as verify:
            archive.process(URL, self.target, self.rows, self.client, capture=True)
        verify.assert_not_called()
        self.assertNotIn('candidate', self.rows[URL])
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.client.submit.assert_called_once_with(URL, retry=True)

    def test_expired_job_recovers_by_lookup(self):
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.client.status.side_effect = archive.ArchiveError('http-404')
        self.client.lookup.return_value = snapshot()
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.assertNotIn('job_id', self.rows[URL])
        self.client.submit.assert_called_once()

    def test_expired_job_cannot_resubmit_when_capture_slots_are_full(self):
        self.rows[URL] = {**self.target, 'job_id': 'old', 'submitted_at': archive.after(-7200)}
        archive.process(URL, self.target, self.rows, self.client, capture=True, allow_submit=False)
        self.client.submit.assert_not_called()
        self.assertEqual(self.rows[URL]['status'], 'queued')
        self.assertNotIn('job_id', self.rows[URL])

    def test_expired_raw_job_keeps_recovery_pending_when_lookup_is_unavailable(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        target = {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}
        for expired in (True, False):
            for blocked in (True, False):
                with self.subTest(expired=expired, blocked=blocked), tempfile.TemporaryDirectory() as directory:
                    rows = {raw: {**target, 'job_id': 'old',
                                  'submitted_at': archive.after(-7200 if expired else -60)}}
                    client = MagicMock()
                    client.status.side_effect = archive.ArchiveError('http-404')
                    client.lookup_retry_after = archive.after(600) if blocked else ''
                    client.lookup.side_effect = archive.ArchiveError('transport-TimeoutError')
                    if blocked:
                        archive.process(raw, target, rows, client, capture=True)
                        client.lookup.assert_not_called()
                    else:
                        with self.assertRaises(archive.ArchiveError):
                            archive.process(raw, target, rows, client, capture=True)
                    self.assertNotIn('job_id', rows[raw])
                    self.assertTrue(rows[raw]['lookup_required'])
                    archive.save_records(rows, {raw}, Path(directory))
                    rows = archive.load_records(Path(directory))
                    client.lookup_retry_after = ''
                    client.lookup.side_effect = None
                    client.lookup.return_value = snapshot(raw)
                    with patch.object(archive, 'verify_snapshot', return_value=True):
                        archive.process(raw, target, rows, client, capture=True)
                    client.submit.assert_not_called()
                    self.assertTrue(archive.valid_snapshot(rows[raw]))
                    self.assertNotIn('lookup_required', rows[raw])

    def test_refresh_error_keeps_previous_good_capture(self):
        old = snapshot(stamp='20260101000000')
        self.rows[URL] = {**self.target, 'snapshot': old, 'job_id': 'pending-123', 'attempts': 1}
        self.client.status.return_value = {'status': 'error', 'status_ext': 'error:read-timeout'}
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.assertEqual(self.rows[URL]['snapshot'], old)
        self.assertEqual(archive.published_snapshots(self.rows, manifests={})[URL]['url'], old['url'])

    def test_unverified_terminal_job_never_resubmits_in_a_loop(self):
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.client.status.return_value = {'status': 'success', 'timestamp': snapshot()['timestamp'], 'original_url': URL}
        with patch.object(archive, 'verify_snapshot', return_value=False):
            archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.client.submit.assert_called_once()
        self.assertNotIn('job_id', self.rows[URL])
        self.assertNotIn('candidate', self.rows[URL])
        self.assertGreater(self.rows[URL]['next_check_at'], archive.now())
        self.assertFalse(archive.valid_snapshot(self.rows[URL]))

    def test_transient_replay_failure_retains_candidate_without_resubmission(self):
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.client.status.return_value = {'status': 'success', 'timestamp': snapshot()['timestamp'], 'original_url': URL}
        with patch.object(archive, 'verify_snapshot', side_effect=archive.ArchiveError('replay-http-404')):
            with self.assertRaises(archive.ArchiveError):
                archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.assertIn('candidate', self.rows[URL])
        self.assertNotIn('job_id', self.rows[URL])
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.client.submit.assert_called_once()
        self.assertTrue(archive.valid_snapshot(self.rows[URL]))

    def test_expired_jobs_do_not_reserve_a_capture_slot(self):
        self.rows[URL] = {**self.target, 'job_id': 'old-job', 'submitted_at': archive.after(-7200)}
        self.assertFalse(archive.active_job(self.rows[URL]))
        archive.process(URL, self.target, self.rows, self.client, capture=False)
        self.client.status.assert_not_called()
        self.client.lookup.assert_called_once_with(URL)
        self.assertNotIn('job_id', self.rows[URL])

    def test_dead_original_with_good_capture_clears_stale_work(self):
        self.rows[URL] = {**self.target, 'snapshot': snapshot(), 'job_id': 'stale',
                          'candidate': snapshot(), 'submitted_at': archive.after(-7200)}
        self.dead.return_value = True
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.assertNotIn('job_id', self.rows[URL])
        self.assertNotIn('candidate', self.rows[URL])
        self.assertEqual(self.rows[URL]['status'], 'available')

    def test_fragments_never_enter_capture_identity_or_poison_a_shard(self):
        original = URL + '#poc'
        target = {**self.target, 'original': original}
        self.rows[URL] = {**target, 'job_id': 'job', 'submitted_at': archive.now()}
        self.client.status.return_value = {'status': 'success', 'timestamp': snapshot()['timestamp'], 'original_url': original}
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.process(URL, target, self.rows, self.client, capture=True)
        self.assertNotIn('#', self.rows[URL]['snapshot']['url'])
        self.assertTrue(archive.valid_snapshot(self.rows[URL]))
        with tempfile.TemporaryDirectory() as directory:
            archive.save_records(self.rows, {URL}, Path(directory))
            self.assertEqual(archive.load_records(Path(directory)), self.rows)

    def test_repeated_unverifiable_capture_gets_increasing_backoff(self):
        self.rows[URL] = {**self.target, 'attempts': 7, 'candidate': snapshot()}
        with patch.object(archive, 'verify_snapshot', return_value=False):
            archive.process(URL, self.target, self.rows, self.client, capture=False)
        self.assertGreater(self.rows[URL]['next_check_at'], archive.after(6 * 3600))

    def test_redirect_homepage_and_capture_predating_poc_are_not_published(self):
        for target, captured in ((self.target, snapshot('https://github.com/')),
                                 ({**self.target, 'not_before': archive.now()}, snapshot(stamp='20260101000000'))):
            rows = {URL: {**target, 'candidate': captured}}
            with patch.object(archive, 'verify_snapshot') as replay:
                archive.process(URL, target, rows, self.client, capture=False)
            replay.assert_not_called()
            self.assertFalse(archive.valid_snapshot(rows[URL]))

    def test_account_errors_are_separate_from_target_errors(self):
        self.assertEqual(archive.service_error('error:max-daily-bandwidth').cooldown, 86400)
        for reason in ('error:filesize-limit', 'error:bandwidth-limit-exceeded',
                       'error:too-many-daily-captures', 'error:soft-time-limit-exceeded'):
            self.assertIsNone(archive.service_error(reason), reason)

    def test_daily_submission_budget_is_durable_and_first_capture_is_retained(self):
        self.rows[URL] = {**self.target, 'submissions': {'date': archive.now()[:10], 'count': 2}}
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.client.submit.assert_not_called()
        old = snapshot(stamp='20260101000000')
        self.rows[URL].update(snapshot=old, candidate=snapshot())
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.assertEqual(self.rows[URL]['snapshot'], old)

    def test_source_snapshots_are_attached_to_their_published_parent(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/PoC.py'
        rows = {raw: {'original': raw, 'parent': URL, 'snapshot': snapshot(raw)}}
        result = archive.published_snapshots(rows, {URL}, manifests={})
        self.assertEqual(result[URL]['files'][0]['original'], raw)
        self.assertEqual(archive.published_snapshots(rows, set(), manifests={}), {})

    def test_saved_files_keep_their_own_cve_association(self):
        import build_pages
        other = 'CVE-2026-5678'
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/CVE-2026-5678/poc.py'
        rows = {raw: {'original': raw, 'parent': URL, 'cves': [other], 'snapshot': snapshot(raw)}}
        ledger = [{'url': URL, 'cve': cve} for cve in (CVE, other)]
        published = archive.published_snapshots(rows, {URL}, manifests={}, release_rows=ledger)
        self.assertEqual(published[URL]['files'][0]['cves'], [other])
        self.assertEqual(build_pages.shown_files(URL, published, cve=CVE), [])
        self.assertEqual(len(build_pages.shown_files(URL, published, cve=other)), 1)

    def test_non_github_child_capture_is_published_under_its_parent(self):
        parent = 'https://hackerone.com/reports/2980839'
        child = parent + '.json'
        rows = {child: {'original': child, 'parent': parent, 'parent_original': parent,
                        'cves': [CVE], 'snapshot': snapshot(child)}}
        published = archive.published_snapshots(rows, {parent}, manifests={}, raw_oids={})
        self.assertEqual(published[parent]['files'], [
            {'original': child, 'url': rows[child]['snapshot']['url'],
             'timestamp': rows[child]['snapshot']['timestamp'], 'cves': [CVE]},
        ])

    def test_new_release_cannot_publish_an_older_capture_for_that_cve(self):
        import build_pages
        other = 'CVE-2026-5678'
        old = snapshot(stamp='20261007014831')
        rows = {URL: {'original': URL, 'cves': [CVE, other], 'snapshot': old}}
        ledger = [{'url': URL, 'cve': CVE, 'created': '2026-10-01T00:00:00Z'},
                  {'url': URL, 'cve': other, 'commit': '2026-11-10T13:10:53Z', 'commit_verified': True}]
        published = archive.published_snapshots(rows, {URL}, manifests={}, release_rows=ledger)
        self.assertEqual(published[URL]['cves'], [CVE])
        self.assertIsNotNone(build_pages.confirmed_snapshot(URL, published, CVE))
        self.assertIsNone(build_pages.confirmed_snapshot(URL, published, other))
        rows[URL]['latest_snapshot'] = snapshot(stamp='20261111120000')
        published = archive.published_snapshots(rows, {URL}, manifests={}, release_rows=ledger)
        self.assertEqual(published[URL]['cves'], [CVE, other])
        self.assertEqual(published[URL]['timestamp'], '20261111120000')

    def test_newer_capture_of_another_original_does_not_replace_this_one(self):
        other = 'https://github.com/owner/other'
        old = snapshot(stamp='20261111120000')
        rows = {URL: {'original': URL, 'cves': [CVE], 'snapshot': old,
                      'latest_snapshot': snapshot(other, stamp='20261211120000')}}
        self.assertEqual(archive.best_snapshot(rows[URL]), old)
        self.assertEqual(archive.published_snapshots(rows, {URL}, manifests={})[URL]['url'], old['url'])

    def test_changed_release_bound_requeues_an_old_verified_capture_once(self):
        old = snapshot(stamp='20261007014831')
        row = {'original': URL, 'snapshot': old, 'not_before': '2026-10-01T00:00:00Z',
               'next_check_at': archive.after(30 * 86400)}
        target = {**self.target, 'not_before': '2026-11-10T13:10:53Z'}
        self.assertEqual(archive.select_targets({URL: target}, {URL: row}, capture=True), [URL])
        row['not_before'] = target['not_before']
        self.assertEqual(archive.select_targets({URL: target}, {URL: row}, capture=True), [])

    def test_recapture_asks_for_fresh_bytes_and_does_not_accept_an_old_match_as_current(self):
        old = snapshot(stamp='20261007014831')
        target = {**self.target, 'not_before': '2026-10-01T00:00:00Z',
                  'recapture_after': '2026-11-10T13:10:53Z'}
        row = {**target, 'snapshot': old}
        self.rows[URL] = row
        with patch.object(archive, 'verify_snapshot', return_value=True):
            row['candidate'] = dict(old)
            archive.verify_candidate(row)
        self.assertEqual(row['status'], 'retry')
        self.assertEqual(row['error'], 'capture-before-latest-release')
        self.assertEqual(archive.best_snapshot(row)['url'], old['url'])
        row.pop('candidate', None)
        archive.process(URL, target, self.rows, self.client, capture=True)
        self.client.submit.assert_called_once_with(URL, retry=True)

    def test_source_file_can_recover_a_dead_parent_without_a_page_capture(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/PoC.py'
        rows = {raw: {'original': raw, 'parent': URL, 'cves': [CVE], 'snapshot': snapshot(raw)}}
        self.dead.return_value = True
        with patch.object(archive, 'eligible_ledger', return_value=[{'cve': CVE, 'url': URL, 'field': 'nuclei'}]):
            self.assertEqual(archive.archived_fallbacks(rows)[CVE], [('nuclei', rows[raw]['snapshot']['url'])])

    def test_companion_only_capture_remains_an_attachment_not_sole_fallback(self):
        revision = 'a' * 40
        primary = f'https://raw.githubusercontent.com/owner/poc/{revision}/poc.py'
        helper = f'https://raw.githubusercontent.com/owner/poc/{revision}/docker-compose.yml'
        reviews = [
            {'cve': CVE, 'repository': 'owner/poc', 'revision': revision,
             'path': 'poc.py', 'sha256': 'b' * 64, 'id': 'primary'},
            {'cve': CVE, 'repository': 'owner/poc', 'revision': revision,
             'path': 'docker-compose.yml', 'sha256': 'd' * 64, 'id': 'helper',
             'companion_only': True},
        ]
        rows = {url: {'original': url, 'parent': URL, 'cves': [CVE],
                      **RAW_PROOF, 'snapshot': snapshot(url)} for url in (primary, helper)}
        self.dead.return_value = True
        with patch.object(archive, 'eligible_ledger', return_value=[{'cve': CVE, 'url': URL}]), \
                patch('source_artifacts.load_reviews', return_value=reviews), \
                patch.object(archive, 'load_source_manifests', return_value={}):
            self.assertFalse(archive.archived_fallbacks({helper: rows[helper]}).get(CVE))
            self.assertEqual(archive.archived_fallbacks(rows)[CVE],
                             [('poc', rows[primary]['snapshot']['url'])])
            published = archive.published_snapshots(rows, {URL, primary}, manifests={})
        self.assertIn(helper, {file['original'] for file in published[URL]['files']})

    def test_dead_parent_fallback_respects_current_source_selection(self):
        from archive_sources import SCAN_VERSION
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/lib.py'
        rows = {raw: {'original': raw, 'parent': URL, 'cves': [CVE], 'snapshot': snapshot(raw)}}
        manifests = {URL: {'complete': True, 'scan_version': SCAN_VERSION, 'revision': 'a' * 40,
                           'files': [{'path': 'poc.py'}]}}
        self.dead.return_value = True
        with patch.object(archive, 'eligible_ledger', return_value=[{'cve': CVE, 'url': URL}]), \
                patch.object(archive, 'load_source_manifests', return_value=manifests):
            self.assertEqual(archive.published_snapshots(rows, {URL}), {})
            self.assertEqual(archive.archived_fallbacks(rows).get(CVE, []), [])

    def test_dead_repo_files_remain_one_poc_with_all_saved_files(self):
        raws = ['https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/' + p
                for p in ('README.md', 'lib.py', 'poc.py')]
        rows = {raw: {'original': raw, 'parent': URL, 'cves': [CVE], 'snapshot': snapshot(raw)} for raw in raws}
        self.dead.return_value = True
        with patch.object(archive, 'eligible_ledger', return_value=[{'cve': CVE, 'url': URL}]), \
                patch.object(archive, 'load_source_manifests', return_value={}):
            fallback = archive.archived_fallbacks(rows)[CVE]
        self.assertEqual(fallback, [('poc', rows[raws[-1]]['snapshot']['url'])])
        published = archive.published_snapshots(rows, {URL, raws[-1]}, manifests={})
        self.assertEqual({r['original'] for r in published[raws[-1]]['files']}, set(raws))

    def test_saved_file_cve_correction_applies_without_recapture(self):
        from archive_sources import SCAN_VERSION
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        correct = 'CVE-2026-5678'
        rows = {raw: {'original': raw, 'parent': URL, 'cves': [CVE], 'snapshot': snapshot(raw)}}
        manifests = {URL: {'complete': True, 'scan_version': SCAN_VERSION, 'revision': 'a' * 40,
                           'files': [{'path': 'poc.py', 'cves': [correct]}]}}
        self.dead.return_value = True
        with patch.object(archive, 'eligible_ledger', return_value=[{'cve': cve, 'url': URL} for cve in (CVE, correct)]), \
                patch.object(archive, 'load_source_manifests', return_value=manifests):
            fallback = archive.archived_fallbacks(rows)
        self.assertFalse(fallback.get(CVE))
        self.assertEqual(fallback[correct], [('poc', rows[raw]['snapshot']['url'])])

    def test_scoped_exclusion_hides_old_raw_revision_but_keeps_new_one(self):
        old, current = ['https://raw.githubusercontent.com/owner/poc/' + revision * 40 + '/poc.py'
                        for revision in ('a', 'b')]
        rows = {raw: {'original': raw, 'parent': URL, 'cves': [CVE], 'snapshot': snapshot(raw)}
                for raw in (old, current)}
        scoped = [{'cve': CVE, 'repository': 'owner/poc', 'revision': 'a' * 40,
                   'revision_scoped': True}]
        with patch('source_artifacts.exclusion_rows', return_value=scoped), \
                patch.object(archive, 'eligible_ledger', return_value=[{'cve': CVE, 'url': URL}]), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'load_raw_oids', return_value={}):
            published = archive.published_snapshots(rows, {URL}, manifests={}, raw_oids={})
            self.dead.return_value = True
            fallback = archive.archived_fallbacks(rows)
        self.assertNotIn(old, published)
        self.assertEqual({file['original'] for file in published[URL]['files']}, {current})
        self.assertEqual(fallback[CVE], [('poc', rows[current]['snapshot']['url'])])

    def test_snapshot_original_alias_keeps_saved_files_on_dead_repo_page(self):
        import build_pages
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        capture = snapshot('http://www.github.com/Owner/PoC')
        rows = {URL: {'original': URL, 'snapshot': capture},
                raw: {'original': raw, 'parent': URL, 'snapshot': snapshot(raw)}}
        published = archive.published_snapshots(rows, {URL}, manifests={})
        self.assertEqual(len(build_pages.shown_files(capture['url'], published)), 1)

    def test_live_pinned_file_can_be_captured_after_branch_link_dies(self):
        parent = URL + '/blob/main/poc.py'
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        target = {'original': raw, 'cves': [CVE], 'priority': '', 'parent': parent,
                  'parents': {parent: parent}, 'expected_blobs': ['b' * 40], 'strict_blobs': True}
        self.rows[raw] = {**target, 'unavailable_since': '2026-01-01T00:00:00Z'}
        self.dead.side_effect = lambda url: url == parent
        archive.process(raw, target, self.rows, self.client, capture=True)
        self.client.submit.assert_called_once_with(raw, retry=False)
        self.assertNotIn('unavailable_since', self.rows[raw])

    def test_empty_dead_link_lookups_back_off_and_recovery_clears_backoff(self):
        self.dead.return_value = True
        for delay in (3600, 6 * 3600, 86400, 3 * 86400, 30 * 86400, 30 * 86400):
            archive.process(URL, self.target, self.rows, self.client, capture=True)
            self.assertGreaterEqual(self.rows[URL]['next_check_at'], archive.after(delay - 5))
        self.client.submit.assert_not_called()
        live = URL + '-live'
        targets = {URL: {**self.target, 'priority': '2099'}, live: {**self.target, 'original': live, 'priority': '2000'}}
        self.rows[URL]['next_check_at'] = ''
        self.assertEqual(archive.select_targets(targets, self.rows, capture=True)[0], live)
        self.dead.return_value = False
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.assertNotIn('empty_lookups', self.rows[URL])
        self.client.submit.assert_called_once_with(URL, retry=False)

    def test_invalid_dead_link_capture_keeps_lookup_backoff(self):
        self.dead.return_value = True
        self.client.lookup.return_value = snapshot(stamp='20250101000000')
        with patch.object(archive, 'verify_snapshot', return_value=False):
            for count, delay in ((1, 3600), (2, 6 * 3600)):
                archive.process(URL, self.target, self.rows, self.client, capture=True)
                self.assertEqual(self.rows[URL]['empty_lookups'], count)
                self.assertGreaterEqual(self.rows[URL]['next_check_at'], archive.after(delay - 5))
        self.client.submit.assert_not_called()
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.assertNotIn('empty_lookups', self.rows[URL])

    def test_recovered_original_keeps_archive_until_it_is_reimported(self):
        self.dead.return_value = False
        self.rows[URL] = {**self.target, 'snapshot': snapshot()}
        with patch.object(archive, 'eligible_ledger', return_value=[{'cve': CVE, 'url': URL, 'gone_reason': 'unavailable'}]):
            self.assertEqual(len(archive.archived_fallbacks(self.rows)[CVE]), 1)

    def test_confirmed_dead_snapshot_is_not_published_as_a_fallback(self):
        saved = snapshot()
        self.rows[URL] = {**self.target, 'snapshot': saved}
        self.dead.side_effect = lambda url: url == saved['url']
        with patch.object(archive, 'eligible_ledger', return_value=[{
                'cve': CVE, 'url': URL, 'gone_reason': 'unavailable'}]):
            self.assertFalse(archive.archived_fallbacks(self.rows).get(CVE))

    def test_dead_latest_snapshot_uses_older_verified_capture(self):
        older = snapshot(stamp='20261211000000')
        latest = snapshot(stamp='20261212000000')
        rows = {URL: {**self.target, 'snapshot': older, 'latest_snapshot': latest}}
        self.dead.side_effect = lambda url: url == latest['url']
        with patch.object(archive, 'eligible_ledger', return_value=[{
                'cve': CVE, 'url': URL, 'gone_reason': 'unavailable'}]):
            self.assertEqual(archive.archived_fallbacks(rows)[CVE], [('poc', older['url'])])
        self.assertEqual(archive.published_snapshots(rows, {URL}, manifests={})[URL]['url'], older['url'])

    def test_selected_source_can_use_newer_capture_than_row_level_blob(self):
        from archive_sources import SCAN_VERSION
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        old, selected = snapshot(raw, '20261211000000'), snapshot(raw, '20261212000000')
        old['blob'], selected['blob'] = 'b' * 40, 'd' * 40
        row = {'original': raw, 'parent': URL, 'cves': [CVE],
               'expected_blobs': ['b' * 40], 'strict_blobs': True,
               'snapshot': old, 'latest_snapshot': selected}
        manifest = {URL: {'complete': True, 'scan_version': SCAN_VERSION, 'revision': 'a' * 40,
                          'files': [{'path': 'poc.py', 'oid': selected['blob'], 'cves': [CVE]}]}}
        with patch.object(archive, 'eligible_ledger', return_value=[{
                'cve': CVE, 'url': URL, 'gone_reason': 'unavailable'}]), \
                patch.object(archive, 'load_source_manifests', return_value=manifest), \
                patch.object(archive, 'load_raw_oids', return_value={}):
            self.assertEqual(archive.archived_fallbacks({raw: row})[CVE], [('poc', selected['url'])])
            row['repository_replaced'] = '12'
            self.assertFalse(archive.archived_fallbacks({raw: row}).get(CVE))
            self.assertEqual(archive.published_snapshots({raw: row}, {URL}, manifests=manifest,
                                                         raw_oids={}), {})

    def test_dead_capture_cannot_bypass_replay_cooldown(self):
        old = snapshot(stamp='20261211000000')
        row = {**self.target, 'snapshot': old}
        self.dead.side_effect = lambda url: url == old['url']
        self.assertIsNone(archive.replayable_snapshot(row, {**self.target,
                                                             'expected_blobs': ['a' * 40]}))

    def test_dead_file_capture_is_not_attached_to_another_fallback(self):
        raws = ['https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/' + name
                for name in ('lib.py', 'poc.py')]
        rows = {raw: {'original': raw, 'parent': URL, 'cves': [CVE],
                      'snapshot': snapshot(raw)} for raw in raws}
        dead = rows[raws[-1]]['snapshot']['url']
        self.dead.side_effect = lambda url: url in {URL, dead}
        with patch.object(archive, 'eligible_ledger', return_value=[{'cve': CVE, 'url': URL}]):
            self.assertEqual(archive.archived_fallbacks(rows)[CVE],
                             [('poc', rows[raws[0]]['snapshot']['url'])])
        published = archive.published_snapshots(rows, {URL, raws[0]}, manifests={})
        self.assertEqual({row['original'] for row in published[raws[0]]['files']}, {raws[0]})

    def test_managed_fallback_does_not_redate_or_remove_legacy_archive_links(self):
        managed = snapshot()['url']
        legacy = archive.snapshot_url(URL + '-legacy', '20200101000000')
        with patch.object(archive, 'load_records', return_value={URL: {**self.target, 'snapshot': snapshot()}}):
            self.assertEqual(releases.published_pairs([{'cve': CVE, 'poc': [managed, legacy]}]), [(CVE, legacy)])
        old = releases.record({}, CVE, URL, observed_at='2026-01-01T00:00:00Z')
        self.dead.return_value = True
        ledger = releases.reconcile({releases.key(CVE, URL): old}, [], observed_at='2026-02-01T00:00:00Z')
        row = ledger[releases.key(CVE, URL)]
        self.assertEqual(row['seen'], '2026-01-01T00:00:00Z')
        self.assertEqual(row['gone_reason'], 'unavailable')

    def test_trending_observation_does_not_withdraw_recovered_archive_fallback(self):
        identity = releases.key(CVE, URL)
        ledger = releases.reconcile({}, [(CVE, URL)], observed_at='2026-01-01T00:00:00Z')
        self.dead.return_value = True
        ledger = releases.reconcile(ledger, [], observed_at='2026-02-01T00:00:00Z')
        self.dead.return_value = False
        releases.record(ledger, CVE, URL, {'repo': 123}, observed_at='2026-03-01T00:00:00Z')
        ledger = releases.reconcile(ledger, [], observed_at='2026-03-01T00:00:00Z')
        self.assertEqual(ledger[identity]['gone_reason'], 'unavailable')
        self.assertEqual(ledger[identity]['gone'], '2026-02-01T00:00:00Z')
        with patch.object(archive, 'eligible_ledger', return_value=list(ledger.values())):
            fallback = archive.archived_fallbacks(records={URL: {**self.target, 'snapshot': snapshot()}})
        self.assertTrue(fallback[CVE])
        ledger = releases.reconcile(ledger, [(CVE, URL)], observed_at='2026-03-01T00:00:00Z')
        self.assertNotIn('gone', ledger[identity])
        self.assertEqual(ledger[identity]['seen'], '2026-01-01T00:00:00Z')

    def test_dead_original_is_only_looked_up_and_blacklist_cannot_be_bypassed(self):
        self.dead.return_value = True
        self.client.lookup.return_value = snapshot()
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.client.submit.assert_not_called()
        with patch.object(archive, 'eligible_ledger', return_value=[{'cve': CVE, 'url': URL}]):
            self.assertEqual(len(archive.archived_fallbacks(self.rows)[CVE]), 1)
            self.assertFalse(archive.archived_fallbacks(self.rows, blacklist={'owner/poc'}))
            self.assertFalse(archive.archived_fallbacks(self.rows, exclusions={(CVE, 'owner/poc')}))
            self.rows[URL]['parent'] = URL + '-parent'
            self.assertFalse(archive.archived_fallbacks(self.rows))

    def test_cooldown_and_checkpoints_survive_merge(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, destination = root / 'incoming', root / 'current'
            incoming = {URL: {**self.target, 'checked_at': archive.now(), 'status': 'retry'}}
            existing = {URL: {**self.target, 'checked_at': '2026-01-01', 'snapshot': snapshot()}}
            archive.save_records(incoming, {URL}, source)
            archive.save_records(existing, {URL}, destination)
            control = {'retry_after': archive.after(300), 'reason': 'http-429'}
            (source / 'control.json').write_text(json.dumps(control))
            with patch.object(sys, 'argv', ['archive', '--directory', str(destination), '--merge-from', str(source)]):
                self.assertEqual(archive.main(), 0)
            self.assertTrue(archive.valid_snapshot(archive.load_records(destination)[URL]))
            self.assertEqual(json.loads((destination / 'control.json').read_text()), control)

    def test_checkpoint_merge_preserves_both_verified_capture_dates(self):
        early = snapshot(stamp='20261001000000')
        late = snapshot(stamp='20261211000000')
        with tempfile.TemporaryDirectory() as directory:
            source, destination = Path(directory) / 'incoming', Path(directory) / 'current'
            incoming = {URL: {**self.target, 'checked_at': '2026-12-12T00:00:00Z', 'status': 'retry'}}
            existing = {URL: {**self.target, 'checked_at': '2026-12-11T00:00:00Z',
                              'snapshot': early, 'latest_snapshot': late}}
            archive.save_records(incoming, {URL}, source)
            archive.save_records(existing, {URL}, destination)
            with patch.object(sys, 'argv', ['archive', '--directory', str(destination), '--merge-from', str(source)]):
                self.assertEqual(archive.main(), 0)
            merged = archive.load_records(destination)[URL]
            self.assertEqual(merged['snapshot'], early)
            self.assertEqual(merged['latest_snapshot'], late)

    def test_checkpoint_merge_preserves_submission_history_independent_of_checked_at(self):
        other = URL + '/other'
        with tempfile.TemporaryDirectory() as directory:
            source, destination = Path(directory) / 'incoming', Path(directory) / 'current'
            incoming = {
                URL: {**self.target, 'checked_at': '2026-12-13T05:32:15Z',
                      'submitted_at': '2026-12-13T02:38:52Z',
                      'submissions': {'date': '2026-12-13', 'count': 0}},
                other: {'original': other, 'cves': [CVE], 'checked_at': '2026-12-13T05:32:25Z',
                        'submitted_at': '2026-12-12T12:35:20Z',
                        'submissions': {'date': '2026-12-12', 'count': 1}},
            }
            current = {
                URL: {**self.target, 'checked_at': '2026-12-13T04:38:30Z',
                      'submitted_at': '2026-12-13T04:35:55Z',
                      'submissions': {'date': '2026-12-13', 'count': 1}},
                other: {'original': other, 'cves': [CVE], 'checked_at': '2026-12-13T04:45:09Z',
                        'submitted_at': '2026-12-13T04:42:50Z',
                        'submissions': {'date': '2026-12-13', 'count': 1}},
            }
            archive.save_records(incoming, set(incoming), source)
            archive.save_records(current, set(current), destination)
            with patch.object(sys, 'argv', ['archive', '--directory', str(destination),
                                            '--merge-from', str(source)]):
                self.assertEqual(archive.main(), 0)
            merged = archive.load_records(destination)
        self.assertEqual(merged[URL]['submitted_at'], current[URL]['submitted_at'])
        self.assertEqual(merged[URL]['submissions'], current[URL]['submissions'])
        self.assertEqual(merged[other]['submitted_at'], current[other]['submitted_at'])
        self.assertEqual(merged[other]['submissions'], current[other]['submissions'])

    def test_checkpoint_merge_unions_raw_oid_shards_and_rejects_conflicts(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        conflict = raw.replace('poc.py', 'other.py')
        deferred = raw.replace('poc.py', 'deferred.py')
        retry = archive.after(7 * 86400)
        with tempfile.TemporaryDirectory() as directory:
            source, destination = Path(directory) / 'incoming', Path(directory) / 'current'
            incoming = {raw: {'oid': BLOB, 'checked_at': archive.now()},
                        conflict: {'oid': 'd' * 40, 'checked_at': archive.now()},
                        deferred: {'error': 'oid-conflict', 'checked_at': archive.now(),
                                   'next_check_at': retry}}
            current = {conflict: {'oid': 'e' * 40, 'checked_at': archive.after(-60)},
                       deferred: {'oid': 'f' * 40, 'checked_at': archive.after(-60)}}
            archive.save_raw_oid_records(incoming, set(incoming), source / 'raw-oids')
            archive.save_raw_oid_records(current, set(current), destination / 'raw-oids')
            with patch.object(sys, 'argv', ['archive', '--directory', str(destination),
                                            '--merge-from', str(source)]):
                self.assertEqual(archive.main(), 0)
                self.assertEqual(archive.main(), 0)
            merged = archive.load_raw_oid_records(destination / 'raw-oids')
        self.assertEqual(merged[raw]['oid'], BLOB)
        self.assertEqual(merged[conflict]['error'], 'oid-conflict')
        self.assertNotIn('oid', merged[conflict])
        self.assertGreaterEqual(merged[conflict]['next_check_at'], archive.after(7 * 86400 - 5))
        self.assertEqual(merged[deferred]['next_check_at'], retry)

    def test_quota_and_retry_after_are_respected(self):
        client = archive.Client('dummy', 'dummy')
        with patch.object(client, 'json', return_value={'daily_captures': 30000, 'daily_captures_limit': 30000, 'available': 3}):
            with self.assertRaises(archive.ArchiveError) as result:
                client.capacity()
            self.assertEqual(result.exception.cooldown, 86400)
        self.assertEqual(archive.retry_delay('1200'), 1200)
        self.assertGreaterEqual(archive.retry_delay('invalid'), 300)
        opener = MagicMock()
        opener.open.side_effect = HTTPError('https://web.archive.org/save', 429, 'wait', {'Retry-After': '600'}, None)
        with patch.object(archive.request, 'build_opener', return_value=opener):
            with self.assertRaises(archive.ArchiveError) as result:
                client.submit(URL)
            self.assertEqual(result.exception.cooldown, 600)

    def test_capture_uses_only_explicit_url_and_never_archives_errors(self):
        client = archive.Client('dummy', 'dummy')
        with patch.object(client, 'json', return_value={'job_id': '1'}) as send:
            client.submit(URL)
        payload = send.call_args.args[1]
        self.assertEqual(payload['capture_all'], '0')
        self.assertEqual(payload['capture_outlinks'], '0')
        self.assertEqual(payload['if_not_archived_within'], '30d')

    def test_live_page_reuses_existing_snapshot_in_capture_mode(self):
        self.client.lookup.return_value = snapshot()
        with patch.object(archive, 'verify_snapshot', return_value=True):
            archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.assertTrue(archive.valid_snapshot(self.rows[URL]))
        self.client.submit.assert_not_called()

    def test_negative_lookup_is_immediately_ready_for_capture(self):
        archive.process(URL, self.target, self.rows, self.client, capture=False)
        self.assertEqual(self.rows[URL]['next_check_at'], '')
        archive.process(URL, self.target, self.rows, self.client, capture=True)
        self.client.lookup.assert_called_once()
        self.client.submit.assert_called_once()

    def test_transport_error_is_not_an_account_cooldown(self):
        from urllib.error import URLError
        opener = MagicMock()
        opener.open.side_effect = URLError(ConnectionResetError())
        with patch.object(archive.request, 'build_opener', return_value=opener):
            with self.assertRaises(archive.ArchiveError) as result:
                archive.Client().lookup(URL)
        self.assertEqual(result.exception.cooldown, 0)
        self.assertEqual(str(result.exception), 'transport-ConnectionResetError')

    def test_replay_error_identifies_the_underlying_transport_failure(self):
        from urllib.error import URLError
        from ssl import SSLError
        for error, label in ((URLError(ConnectionRefusedError()), 'ConnectionRefusedError'),
                             (URLError('name lookup failed'), 'URLError'), (SSLError(1, 'TLS failure'), 'SSLError')):
            opener = MagicMock()
            opener.open.side_effect = error
            with self.subTest(label=label), patch.object(archive.request, 'build_opener', return_value=opener), \
                    patch.object(archive, 'LAST_REPLAY', 0):
                with self.assertRaises(archive.ArchiveError) as result:
                    archive.verify_snapshot(snapshot(), URL)
            self.assertEqual(str(result.exception), 'replay-' + label)
        client = archive.Client()
        client.operation = 'replay'
        for key in range(5):
            problem = client.failure(str(key), result.exception)
        self.assertEqual(problem.cooldown, 900)

    def test_old_unseen_pages_and_files_cannot_be_starved_by_new_pages(self):
        targets = {f'{URL}/{i}': {**self.target, 'priority': '2026-10-22'} for i in range(100)}
        targets[URL] = {**self.target, 'priority': ''}
        targets['file'] = {**self.target, 'parent': URL, 'priority': '2026-01-01'}
        selected = archive.select_targets(targets, {})
        self.assertIn(URL, selected[:4])
        self.assertIn('file', selected[:4])
        self.assertEqual(len(selected), len(set(selected)))

    def test_lookup_sweep_continues_after_one_connection_failure(self):
        urls = [URL + str(i) for i in range(3)]
        targets = {u: {**self.target, 'original': u} for u in urls}
        def lookup(url):
            if url == urls[0]:
                raise archive.ArchiveError('transport-ConnectionResetError')
            return snapshot(url)
        self.client.lookup.side_effect = lookup
        with tempfile.TemporaryDirectory() as directory, patch.object(archive, 'verify_snapshot', return_value=True):
            archive.lookup_pages(targets, self.rows, self.client, Path(directory), 3, 10)
            self.assertEqual(len(archive.load_records(Path(directory))), 3)
            self.assertEqual(sum(archive.valid_snapshot(r) for r in self.rows.values()), 2)
            self.assertFalse((Path(directory) / 'lookup-control.json').exists())

    def test_capacity_uses_documented_millisecond_cache_buster(self):
        client = archive.Client('dummy', 'dummy')
        with patch.object(client, 'json', return_value={'available': 3}) as call, patch.object(archive.time, 'time', return_value=1234.5):
            self.assertEqual(client.capacity(), 3)
        call.assert_called_once_with(archive.API + '/status/user?_t=1234500', auth=True)

    def test_completed_jobs_waiting_for_status_do_not_occupy_available_slots(self):
        clock, visited = [0.0], []
        base = datetime.now(timezone.utc).replace(microsecond=0)
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        targets = {raw: {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}}
        pending = {URL + str(i): {**self.target, 'original': URL + str(i), 'job_id': f'job-{i}',
                                  'submitted_at': archive.now(), 'next_check_at': ''} for i in range(3)}
        targets.update({k: {**self.target, 'original': k} for k in pending})
        def process(key, target, rows, client, **kwargs):
            visited.append(key)
            clock[0] += 5
            rows.setdefault(key, dict(target)).update(next_check_at=archive.after(3600), status='pending')
        with tempfile.TemporaryDirectory() as directory:
            archive.save_records(pending, set(pending), Path(directory))
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', return_value=3), \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(archive, 'now', side_effect=lambda: (base + timedelta(seconds=clock[0])).strftime('%Y-%m-%dT%H:%M:%SZ')), \
                    patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(archive.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--limit', '1', '--max-seconds', '60']):
                self.assertEqual(archive.main(), 0)
        self.assertIn(raw, visited)

    def test_capture_slots_are_consumed_and_refreshed_before_more_submissions(self):
        clock, checked, submitted = [100.0], [], []
        base = datetime.now(timezone.utc).replace(microsecond=0)
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/'
        targets = {raw + name: {**self.target, 'original': raw + name, 'parent': URL, **RAW_PROOF}
                   for name in ('a.py', 'b.py')}
        def capacity(client):
            checked.append(clock[0])
            return 1 if len(checked) in {2, 4} else 0
        def process(key, target, rows, client, **kwargs):
            self.assertTrue(kwargs['allow_submit'])
            submitted.append(clock[0])
            client.last_submit = clock[0]
            rows[key] = {**target, 'status': 'available', 'next_check_at': archive.after(3600)}
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', autospec=True, side_effect=capacity), \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(archive, 'now', side_effect=lambda: (base + timedelta(seconds=clock[0] - 100)).strftime('%Y-%m-%dT%H:%M:%SZ')), \
                    patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(archive.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--limit', '2', '--max-seconds', '240']):
                self.assertEqual(archive.main(), 0)
        self.assertEqual(checked, [100, 130, 160, 190])
        self.assertEqual(submitted, [130, 190])

    def test_raw_verification_has_priority_without_starving_page_captures(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/'
        targets = {raw + str(i) + '.py': {**self.target, 'original': raw + str(i) + '.py',
                                          'parent': URL, **RAW_PROOF} for i in range(5)}
        targets.update({URL + str(i): {**self.target, 'original': URL + str(i)} for i in range(2)})
        rows = {key: {**target, 'candidate': snapshot(key),
                      'next_check_at': archive.after(-10 if target.get('parent') else -3600)} for key, target in targets.items()}
        visited = []
        def process(key, target, state, client, **kwargs):
            visited.append(key)
            state[key] = {**target, 'status': 'available', 'next_check_at': archive.after(3600)}
        with tempfile.TemporaryDirectory() as directory:
            archive.save_records(rows, set(rows), Path(directory))
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', return_value=3), \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '120']):
                self.assertEqual(archive.main(), 0)
        self.assertEqual([bool(targets[k].get('parent')) for k in visited], [True, True, True, True, False, True, False])

    def test_uncertain_file_submission_resumes_instead_of_waiting_behind_new_files(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/'
        targets = {raw + str(i) + '.py': {**self.target, 'original': raw + str(i) + '.py',
                                          'parent': URL, **RAW_PROOF} for i in range(20)}
        uncertain = raw + 'uncertain.py'
        targets[uncertain] = {**self.target, 'original': uncertain, 'parent': URL, **RAW_PROOF}
        rows = {uncertain: {**targets[uncertain], 'lookup_required': True, 'submitted_at': archive.after(-7200)}}
        visited = []
        def process(key, target, state, client, **kwargs):
            visited.append(key)
            state[key] = {**target, 'status': 'available', 'next_check_at': archive.after(3600)}
        with tempfile.TemporaryDirectory() as directory:
            archive.save_records(rows, set(rows), Path(directory))
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', return_value=3), \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--limit', '1', '--max-seconds', '120']):
                self.assertEqual(archive.main(), 0)
        self.assertIn(uncertain, visited[:2])

    def test_recovered_file_keeps_capture_priority_across_worker_restarts(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/'
        targets = {raw + str(i) + '.py': {**self.target, 'original': raw + str(i) + '.py',
                                        'parent': URL + str(i), **RAW_PROOF} for i in range(100)}
        recovered = raw + 'recovered.py'
        targets[recovered] = {**self.target, 'original': recovered, 'parent': URL,
                              'priority': '2026-01-01', **RAW_PROOF}
        rows = {recovered: {**targets[recovered], 'status': 'queued', 'submitted_at': archive.after(-7200),
                            'lookup_checked_at': archive.now(), 'next_check_at': ''}}
        with tempfile.TemporaryDirectory() as directory:
            archive.save_records(rows, set(rows), Path(directory))
            selected = archive.select_targets(targets, archive.load_records(Path(directory)), capture=True)
        self.assertIn(recovered, selected[:4])
        self.assertEqual(len(selected), len(targets))

    def test_target_access_failure_does_not_masquerade_as_bad_credentials(self):
        client = archive.Client('dummy', 'dummy')
        opener = MagicMock()
        opener.open.side_effect = HTTPError(archive.API, 401, 'target access denied', {}, None)
        with patch.object(archive.request, 'build_opener', return_value=opener), patch.object(client, 'account', return_value={'available': 0}):
            with self.assertRaises(archive.ArchiveError) as result:
                client.submit(URL)
        self.assertFalse(result.exception.fatal)
        self.assertEqual(str(result.exception), 'target-http-401')

    def test_capacity_reports_available_slots_without_counting_local_jobs(self):
        client = archive.Client('dummy', 'dummy')
        with patch.object(client, 'account', return_value={'available': 0, 'processing': 3}):
            self.assertEqual(client.capacity(), 0)
        with patch.object(client, 'account', return_value={'available': 3, 'processing': 0}):
            self.assertEqual(client.capacity(), 3)

    def test_capture_server_failures_are_separate_from_service_limits(self):
        for reason in ('http-502', 'http-503', 'invalid-response', 'invalid-capacity-response', 'service-transport-failures'):
            self.assertTrue(archive.capture_api_unavailable(archive.ArchiveError(reason)))
            self.assertFalse(archive.capture_api_unavailable(archive.ArchiveError(reason, fatal=True)))
        for reason in ('http-429', 'http-403', 'daily-quota-exhausted', 'error:user-session-limit',
                       'error:blocked-client-ip', 'error:max-daily-bandwidth', 'unknown-error'):
            self.assertFalse(archive.capture_api_unavailable(archive.ArchiveError(reason)))
        opener = MagicMock()
        opener.open.side_effect = HTTPError(archive.API, 503, 'unavailable', {'Retry-After': '1200'}, None)
        with patch.object(archive.request, 'build_opener', return_value=opener):
            with self.assertRaises(archive.ArchiveError) as caught:
                archive.Client().json(archive.API + '/status/user')
        self.assertGreaterEqual(caught.exception.cooldown, 1200)

    def test_replay_server_failure_has_a_cooldown_and_counts_as_an_outage(self):
        opener = MagicMock()
        opener.open.side_effect = HTTPError(URL, 503, 'unavailable', {}, None)
        with patch.object(archive.request, 'build_opener', return_value=opener), \
                patch.object(archive.time, 'sleep'):
            with self.assertRaises(archive.ArchiveError) as caught:
                archive.verify_snapshot(snapshot(), URL)
        self.assertEqual(str(caught.exception), 'replay-http-503')
        self.assertGreaterEqual(caught.exception.cooldown, 600)
        self.assertTrue(archive.service_outage(caught.exception))

    def test_invalid_capacity_response_keeps_due_replay_available(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        targets = {URL: self.target, raw: {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            archive.save_records({raw: {**targets[raw], 'candidate': snapshot(raw)}}, {raw}, path)
            def process(key, target, rows, client, **kwargs):
                self.assertEqual(key, raw)
                self.assertFalse(kwargs['allow_submit'])
                rows[key] = {**target, 'status': 'available', 'snapshot': snapshot(raw)}
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', side_effect=archive.ArchiveError('invalid-capacity-response', cooldown=300)) as capacity, \
                    patch.object(archive, 'process', side_effect=process) as work, \
                    patch.object(archive.time, 'sleep', side_effect=AssertionError('No work should wait')), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '60']):
                self.assertEqual(archive.main(), 1)
            capacity.assert_called_once()
            work.assert_called_once()
            self.assertIn('capture_retry_after', json.loads((path / 'control.json').read_text()))
            self.assertNotIn('retry_after', json.loads((path / 'control.json').read_text()))
            self.assertTrue(archive.valid_snapshot(archive.load_records(path)[raw]))

    def test_capacity_transport_outage_does_not_starve_delayed_raw_verification(self):
        clock, checked, visited = [0.0], [], []
        base = datetime.now(timezone.utc).replace(microsecond=0)
        stamp = lambda seconds=0: (base + timedelta(seconds=clock[0] + seconds)).strftime('%Y-%m-%dT%H:%M:%SZ')
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/'
        targets = {URL: self.target, **{raw + name: {**self.target, 'original': raw + name,
                                                     'parent': URL, **RAW_PROOF}
                                       for name in ('a.py', 'b.py')}}
        rows = {key: {**targets[key], 'candidate': snapshot(key), 'next_check_at': stamp(delay)}
                for key, delay in ((raw + 'a.py', 120), (raw + 'b.py', 150))}
        def capacity():
            checked.append(clock[0])
            raise archive.ArchiveError('transport-ConnectionRefusedError')
        def process(key, target, state, client, **kwargs):
            self.assertFalse(kwargs['allow_submit'])
            visited.append(key)
            state[key] = {**target, 'status': 'available', 'snapshot': snapshot(key)}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            archive.save_records(rows, set(rows), path)
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', side_effect=capacity), \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(archive, 'now', side_effect=stamp), \
                    patch.object(archive, 'after', side_effect=stamp), \
                    patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(archive.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '240']):
                self.assertEqual(archive.main(), 1)
            self.assertEqual(visited, [raw + 'a.py', raw + 'b.py'])
            self.assertEqual(checked, [0, 30, 90])
            self.assertNotIn('retry_after', json.loads((path / 'control.json').read_text()))
            self.assertTrue(all(archive.valid_snapshot(archive.load_records(path)[key]) for key in visited))

    def test_capacity_transport_pause_recovered_in_batch_stays_successful(self):
        clock = [0.0]
        base = datetime.now(timezone.utc).replace(microsecond=0)
        stamp = lambda seconds=0: (base + timedelta(seconds=clock[0] + seconds)).strftime('%Y-%m-%dT%H:%M:%SZ')
        def complete(key, target, rows, client, **kwargs):
            rows[key] = {**target, 'status': 'not-found', 'next_check_at': stamp(3600)}
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(archive, 'inventory', return_value={URL: self.target}), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', side_effect=[archive.ArchiveError('transport-TimeoutError'), 1]) as capacity, \
                    patch.object(archive, 'process', side_effect=complete) as process, \
                    patch.object(archive, 'now', side_effect=stamp), \
                    patch.object(archive, 'after', side_effect=stamp), \
                    patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(archive.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '100']):
                self.assertEqual(archive.main(), 0)
            self.assertEqual(capacity.call_count, 2)
            process.assert_called_once()
            self.assertGreaterEqual(clock[0], 30)

    def test_idle_capture_does_not_report_transport_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(archive, 'inventory', return_value={}), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity') as capacity, \
                    patch.object(archive, 'process') as process, \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '1']):
                self.assertEqual(archive.main(), 0)
            capacity.assert_not_called()
            process.assert_not_called()

    def test_capture_and_replay_transport_breakers_preserve_checkpoints_and_fail_batch(self):
        for operation, control_name in (('capture', 'control.json'), ('replay', 'replay-control.json')):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                row = {**self.target, 'candidate': snapshot()} if operation == 'replay' else {**self.target}
                archive.save_records({URL: row}, {URL}, path)
                def blocked(key, target, rows, client, **kwargs):
                    client.operation = operation
                    raise archive.ArchiveError('service-transport-failures', cooldown=900)
                with patch.object(archive, 'inventory', return_value={URL: self.target}), \
                        patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                        patch.object(archive.Client, 'capacity', return_value=1) as capacity, \
                        patch.object(archive, 'process', side_effect=blocked), \
                        patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '2']):
                    self.assertEqual(archive.main(), 1)
                self.assertEqual(capacity.call_count, int(operation == 'capture'))
                saved = archive.load_records(path)[URL]
                self.assertEqual(saved['status'], 'retry')
                self.assertEqual(saved['error'], 'service-transport-failures')
                self.assertGreater(saved['next_check_at'], archive.now())
                self.assertTrue((path / control_name).exists())

    def test_replay_transport_pause_recovered_in_batch_stays_successful(self):
        clock = [0.0]
        base = datetime.now(timezone.utc).replace(microsecond=0)
        class ClockDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return (base + timedelta(seconds=clock[0])).astimezone(tz) if tz else base + timedelta(seconds=clock[0])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            archive.save_records({URL: {**self.target, 'candidate': snapshot(), 'next_check_at': ''}}, {URL}, path)
            with patch.object(archive, 'inventory', return_value={URL: self.target}), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive, 'verify_snapshot', side_effect=[archive.ArchiveError('service-transport-failures', cooldown=10), True]) as verify, \
                    patch.object(archive, 'datetime', ClockDateTime), \
                    patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(archive.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '60']):
                self.assertEqual(archive.main(), 0)
            self.assertEqual(verify.call_count, 2)
            self.assertTrue(archive.valid_snapshot(archive.load_records(path)[URL]))

    def test_capacity_transport_backoff_survives_restart_but_explicit_limits_pause_all_work(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        target = {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}
        for transport in (True, False):
            clock = [0.0]
            state = {'capacity_retry_after' if transport else 'retry_after': archive.after(600)}
            with self.subTest(transport=transport), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                archive.save_records({raw: {**target, 'candidate': snapshot(raw)}}, {raw}, path)
                (path / 'control.json').write_text(json.dumps(state))
                def process(key, target, rows, client, **kwargs):
                    self.assertFalse(kwargs['allow_submit'])
                    rows[key] = {**target, 'status': 'available'}
                with patch.object(archive, 'inventory', return_value={URL: self.target, raw: target}), \
                        patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                        patch.object(archive.Client, 'capacity') as capacity, \
                        patch.object(archive, 'process', side_effect=process) as work, \
                        patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                        patch.object(archive.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                        patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '60']):
                    self.assertEqual(archive.main(), 0)
                capacity.assert_not_called()
                self.assertEqual(work.call_count, int(transport))

    def test_pending_recovery_obeys_host_block_and_does_not_resubmit_old_revision(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        target = {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}
        for blocked in (True, False):
            targets = {URL: self.target, **({raw: target} if blocked else {})}
            rows = {raw: {**target, 'lookup_required': True},
                    URL: {**self.target, 'next_check_at': archive.after(86400)}}
            if blocked:
                other = raw.replace('poc.py', 'other.py')
                rows[other] = {**target, 'original': other, 'host_retry_after': archive.after(86400)}
            clock = [100.0]
            with self.subTest(blocked=blocked), tempfile.TemporaryDirectory() as directory:
                archive.save_records(rows, set(rows), Path(directory))
                with patch.object(archive, 'inventory', return_value=targets), \
                        patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                        patch.object(archive.Client, 'lookup', return_value=None) as lookup, \
                        patch.object(archive.Client, 'submit') as submit, \
                        patch.object(archive.Client, 'capacity', return_value=3), \
                        patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                        patch.object(archive.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                        patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '60']):
                    self.assertEqual(archive.main(), 0)
                lookup.assert_called_once_with(raw)
                submit.assert_not_called()
                self.assertEqual(archive.load_records(Path(directory))[raw]['status'], 'queued')

    def test_expired_raw_job_without_exact_oid_is_deferred_once(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        target = {**self.target, 'original': raw, 'parent': URL}
        row = {**target, **RAW_PROOF, 'job_id': 'expired-job',
               'submitted_at': archive.after(-3601), 'next_check_at': ''}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            archive.save_records({raw: row}, {raw}, path)
            with patch.object(archive, 'inventory', return_value={raw: target}), \
                    patch.object(archive, 'credentials', return_value=('', '')), \
                    patch.object(archive.Client, 'status') as status, \
                    patch.object(archive.Client, 'lookup') as lookup, \
                    patch.object(archive.time, 'sleep') as sleep, \
                    patch.object(sys, 'argv', ['archive_pocs', '--directory', directory, '--max-seconds', '10']):
                self.assertEqual(archive.main(), 0)
                self.assertEqual(archive.main(), 0)
            saved = archive.load_records(path)[raw]
        self.assertEqual(saved['status'], 'awaiting-source-oid')
        self.assertGreaterEqual(saved['next_check_at'], archive.after(7 * 86400 - 5))
        self.assertEqual(saved['job_id'], 'expired-job')
        status.assert_not_called()
        lookup.assert_not_called()
        sleep.assert_not_called()

    def test_status_transport_breaker_keeps_replay_running_but_rate_limits_stop_it(self):
        for reason in ('service-transport-failures', 'http-502', 'invalid-response', 'http-429'):
            transport = reason != 'http-429'
            clock, visited = [0.0], []
            base = datetime.now(timezone.utc).replace(microsecond=0)
            stamp = lambda seconds=0: (base + timedelta(seconds=clock[0] + seconds)).strftime('%Y-%m-%dT%H:%M:%SZ')
            raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
            targets = {URL: self.target, raw: {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}}
            rows = {URL: {**self.target, 'job_id': 'pending-job', 'submitted_at': stamp(), 'next_check_at': ''},
                    raw: {**targets[raw], 'candidate': snapshot(raw), 'next_check_at': stamp(60)}}
            def process(key, target, state, client, **kwargs):
                visited.append(key)
                if key == URL:
                    client.operation = 'capture-status'
                    raise archive.ArchiveError(reason, cooldown=900)
                self.assertFalse(kwargs['allow_submit'])
                state[key] = {**target, 'status': 'available', 'snapshot': snapshot(key)}
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                archive.save_records(rows, set(rows), path)
                with patch.object(archive, 'inventory', return_value=targets), \
                        patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                        patch.object(archive.Client, 'capacity') as capacity, \
                        patch.object(archive, 'process', side_effect=process), \
                        patch.object(archive, 'now', side_effect=stamp), patch.object(archive, 'after', side_effect=stamp), \
                        patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                        patch.object(archive.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                        patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '120']):
                    self.assertEqual(archive.main(), int(transport))
                capacity.assert_not_called()
                self.assertEqual(visited, [URL, raw] if transport else [URL])
                control = json.loads((path / 'control.json').read_text())
                self.assertIn('capture_retry_after' if transport else 'retry_after', control)
                if transport:
                    self.assertNotIn('retry_after', control)
                self.assertEqual(archive.load_records(path)[URL]['job_id'], 'pending-job')

    def test_capture_status_service_errors_fail_the_batch(self):
        for reason in ('error:internal-server-error', 'error:celery', 'error:no-browsers-available'):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                row = {**self.target, 'job_id': 'pending-job',
                       'submitted_at': archive.now(), 'next_check_at': ''}
                archive.save_records({URL: row}, {URL}, path)

                def status(client, job):
                    client.operation = 'capture-status'
                    client.succeeded()
                    return {'status': 'error', 'status_ext': reason}

                with patch.object(archive, 'inventory', return_value={URL: self.target}), \
                        patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                        patch.object(archive.Client, 'status', autospec=True, side_effect=status), \
                        patch.object(archive.Client, 'capacity') as capacity, \
                        patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory,
                                                   '--limit', '1', '--max-seconds', '300']):
                    self.assertEqual(archive.main(), 1)
                capacity.assert_not_called()
                saved = archive.load_records(path)[URL]
                self.assertEqual(saved['error'], reason)
                control = json.loads((path / 'control.json').read_text())
                self.assertGreater(control['capture_retry_after'], archive.now())

    def test_pending_work_is_paced_and_cannot_exceed_submission_limit(self):
        clock, submitted, checked = [100.0], [], []
        targets = {URL + str(i): {**self.target, 'original': URL + str(i)} for i in range(50)}
        rows = {k: {**t, 'lookup_required': True} for k, t in targets.items()}
        def process(key, target, state, client, **kwargs):
            checked.append(clock[0])
            state[key] = {**target, 'status': 'not-found'}
            if kwargs['allow_submit']:
                clock[0] += max(0, client.interval - (clock[0] - client.last_submit))
                client.last_submit = clock[0]
                submitted.append(clock[0])
        with tempfile.TemporaryDirectory() as directory:
            archive.save_records(rows, set(rows), Path(directory))
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', return_value=3), \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(archive.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--limit', '2', '--max-seconds', '120']):
                self.assertEqual(archive.main(), 0)
        self.assertEqual(len(submitted), 2)
        self.assertGreaterEqual(submitted[1] - submitted[0], archive.CAPTURE_INTERVAL)
        self.assertLessEqual(len(checked), 120 / archive.PENDING_INTERVAL)
        self.assertTrue(all(b - a >= archive.PENDING_INTERVAL for a, b in zip(checked, checked[1:])))

    def test_capture_api_pause_survives_restart_without_losing_uncertain_jobs(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        fresh, uncertain, expired = URL + '-fresh', URL + '-uncertain', URL + '-expired'
        targets = {key: {**self.target, 'original': key} for key in (fresh, uncertain, expired)}
        targets[raw] = {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}
        rows = {raw: {**targets[raw], 'candidate': snapshot(raw)},
                uncertain: {**targets[uncertain], 'lookup_required': True, 'submissions': {'date': archive.now()[:10], 'count': 1}},
                expired: {**targets[expired], 'job_id': 'old-job', 'submitted_at': archive.after(-86400)}}
        for mode in ('--capture', '--lookup-pages', ''):
            visited = []
            def process(key, target, state, client, **kwargs):
                visited.append(key)
                self.assertNotIn(key, (uncertain, expired))
                state[key] = {**target, 'status': 'available', 'snapshot': snapshot(key)}
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                archive.save_records(rows, set(rows), path)
                control = {'capture_retry_after': archive.after(900), 'capture_interval': 30}
                (path / 'control.json').write_text(json.dumps(control))
                with patch.object(archive, 'inventory', return_value=targets), \
                        patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                        patch.object(archive.Client, 'capacity') as capacity, \
                        patch.object(archive.Client, 'status') as status, \
                        patch.object(archive.Client, 'submit') as submit, \
                        patch.object(archive, 'process', side_effect=process), \
                        patch.object(archive.time, 'sleep', side_effect=AssertionError('Paused work must not idle this batch')), \
                        patch.object(sys, 'argv', ['archive_pocs', *([mode] if mode else []), '--directory', directory, '--max-seconds', '60']):
                    self.assertEqual(archive.main(), 0)
                self.assertCountEqual(visited, [raw] if mode == '--capture' else [raw, fresh])
                capacity.assert_not_called()
                status.assert_not_called()
                submit.assert_not_called()
                saved = archive.load_records(path)
                self.assertEqual(saved[uncertain], rows[uncertain])
                self.assertEqual(saved[expired], rows[expired])
                self.assertEqual(json.loads((path / 'control.json').read_text()), control)

    def test_lookup_verifies_raw_backlog_before_discovering_more_pages(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        targets = {URL: self.target, raw: {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}}
        self.rows[raw] = {**targets[raw], 'candidate': snapshot(raw)}
        with tempfile.TemporaryDirectory() as directory, patch.object(archive, 'verify_snapshot', return_value=True) as verify:
            archive.lookup_pages(targets, self.rows, self.client, Path(directory), 1, 10)
        verify.assert_called_once()
        self.client.lookup.assert_not_called()
        self.assertTrue(archive.valid_snapshot(self.rows[raw]))

    def test_paused_verification_backlog_does_not_grow_or_get_reprocessed(self):
        self.client.replay_retry_after = archive.after(900)
        targets = {URL: self.target, URL + '-new': {**self.target, 'original': URL + '-new'}}
        self.rows[URL] = {**self.target, 'candidate': snapshot()}
        with tempfile.TemporaryDirectory() as directory, patch.object(archive, 'verify_snapshot') as verify:
            archive.lookup_pages(targets, self.rows, self.client, Path(directory), 1, 10)
        verify.assert_not_called()
        self.client.lookup.assert_not_called()
        self.assertNotIn('checked_at', self.rows[URL])

    def test_not_yet_due_candidates_do_not_consume_lookup_batch_slots(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        targets = {URL: self.target, raw: {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}}
        self.rows[raw] = {**targets[raw], 'candidate': snapshot(raw), 'next_check_at': archive.after(600)}
        pending = copy.deepcopy(self.rows[raw])
        self.client.lookup.return_value = snapshot()
        with tempfile.TemporaryDirectory() as directory, patch.object(archive, 'verify_snapshot', return_value=True):
            archive.lookup_pages(targets, self.rows, self.client, Path(directory), 1, 10)
        self.client.lookup.assert_called_once_with(URL)
        self.assertTrue(archive.valid_snapshot(self.rows[URL]))
        self.assertEqual(self.rows[raw], pending)

    def test_queued_lookup_observes_rate_limit_after_waiting_for_its_slot(self):
        client = archive.Client()
        opener = MagicMock()
        opener.open.side_effect = HTTPError(archive.AVAILABILITY, 429, 'rate limit', {'Retry-After': '600'}, None)
        with patch.object(archive.request, 'build_opener', return_value=opener), patch.object(archive.time, 'sleep'):
            with self.assertRaisesRegex(archive.ArchiveError, 'http-429'):
                client.lookup(URL)
            self.assertGreater(client.lookup_retry_after, archive.after(590))
            client.lookup_retry_after = ''
            def block_during_wait(seconds):
                client.lookup_retry_after = archive.after(600)
            with patch.object(archive.time, 'sleep', side_effect=block_during_wait):
                with self.assertRaisesRegex(archive.ArchiveError, 'lookup-cooldown'):
                    client.lookup(URL + '-second')
        opener.open.assert_called_once()

    def test_queued_replay_observes_cooldown_without_consuming_a_verification_attempt(self):
        client = archive.Client()
        row = {**self.target, 'candidate': snapshot()}
        def block_during_wait(seconds):
            client.replay_retry_after = archive.after(600)
        with patch.object(archive.time, 'sleep', side_effect=block_during_wait), \
                patch.object(archive.request, 'build_opener') as opener:
            archive.verify_candidate(row, client)
        opener.assert_not_called()
        self.assertIn('candidate', row)
        self.assertEqual(row['verify_attempts'], 0)
        self.assertEqual(row['next_check_at'], client.replay_retry_after)

    def test_capture_loop_does_not_rewrite_paused_replay_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            rows = {URL: {**self.target, 'candidate': snapshot(), 'next_check_at': ''}}
            archive.save_records(rows, set(rows), path)
            (path / 'replay-control.json').write_text(json.dumps({'retry_after': archive.after(600)}))
            with patch.object(archive, 'inventory', return_value={URL: self.target}), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive, 'process') as process, \
                    patch.object(archive.Client, 'capacity') as capacity, \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '60']):
                self.assertEqual(archive.main(), 0)
            process.assert_not_called()
            capacity.assert_not_called()
            self.assertEqual(rows, archive.load_records(path))

    def test_source_captures_use_http_without_browser_behaviors(self):
        client = archive.Client('dummy', 'dummy')
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        with patch.object(client, 'json', return_value={'job_id': '1'}) as send:
            client.submit(raw)
        payload = send.call_args.args[1]
        self.assertEqual(payload['force_get'], '1')
        self.assertEqual(payload['js_behavior_timeout'], '0')
        self.assertEqual(payload['if_not_archived_within'], '36500d')

    def test_file_backfill_gets_most_slots_without_starving_old_or_recent_pages(self):
        targets = {f'file-{i}': {**self.target, 'parent': f'repo-{i}'} for i in range(200)}
        targets.update({f'page-{i}': {**self.target, 'priority': f'2026-{i:04}'} for i in range(200)})
        selected = archive.select_targets(targets, {}, capture=True)
        self.assertEqual(sum(bool(targets[k].get('parent')) for k in selected[:100]), 80)
        self.assertIn('page-0', selected[:10])
        self.assertIn('page-199', selected[:10])
        self.assertEqual(len(selected), len(targets))

    def test_reviewed_raw_lane_preserves_regular_files_and_pages(self):
        targets = {f'reviewed-{i}': {**self.target, 'parent': f'reviewed-repo-{i}',
                                     'reviewed_primary': True} for i in range(40)}
        targets.update({f'regular-{i}': {**self.target, 'parent': f'regular-repo-{i}'}
                        for i in range(100)})
        targets.update({f'page-{i}': {**self.target, 'priority': f'2026-{i:04}'}
                        for i in range(100)})
        selected = archive.select_targets(targets, {}, capture=True)
        first = selected[:40]
        self.assertEqual(sum(key.startswith('reviewed-') for key in first), 8)
        self.assertEqual(sum(key.startswith('regular-') for key in first), 24)
        self.assertEqual(sum(key.startswith('page-') for key in first), 8)
        self.assertEqual(len(selected), len(targets))
        self.assertEqual(len(set(selected)), len(selected))

    def test_recent_reviewed_source_reaches_bounded_capture_lookup_and_file_queues(self):
        targets = {}
        for i in range(150):
            parent = f'reviewed-page-{i}'
            targets[parent] = {'original': parent, 'cves': ['CVE-2024-4577'],
                               'priority': '2026-01', 'reviewed_primary': True}
            targets[f'reviewed-file-{i}'] = {'original': f'reviewed-file-{i}',
                                              'cves': ['CVE-2024-4577'], 'parent': parent,
                                              'priority': '2026-01', 'reviewed_primary': True}
        for i in range(300):
            targets[f'page-{i}'] = {'original': f'page-{i}', 'cves': [CVE], 'priority': '2026-06'}
            targets[f'file-{i}'] = {'original': f'file-{i}', 'cves': [CVE],
                                    'parent': f'page-{i}', 'priority': '2026-06'}
        targets['reviewed-page-149']['priority'] = '2026-12'
        targets['reviewed-file-149']['priority'] = '2026-12'

        captured = archive.select_targets(targets, {}, capture=True)[:200]
        looked_up = archive.select_targets({key: target for key, target in targets.items()
                                            if not target.get('parent')}, {})[:500]
        files = archive.select_targets({key: target for key, target in targets.items()
                                        if target.get('parent')}, {})[:150]
        self.assertIn('reviewed-file-149', captured)
        self.assertIn('reviewed-page-149', looked_up)
        self.assertIn('reviewed-file-149', files)
        self.assertTrue(any(key.startswith('file-') for key in captured[:40]))
        self.assertTrue(any(key.startswith('page-') for key in captured[:40]))
        self.assertTrue(any(key.startswith('page-') for key in looked_up[:40]))
        self.assertTrue(any(key.startswith('file-') for key in files[:40]))

    def test_verified_immutable_files_do_not_consume_recapture_slots(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        target = {**self.target, 'original': raw, 'parent': URL, **RAW_PROOF}
        rows = {raw: {**target, 'snapshot': snapshot(raw), 'next_check_at': archive.after(-1)}}
        self.assertEqual(archive.select_targets({raw: target, URL: self.target}, rows, capture=True), [URL])
        self.assertIn(raw, archive.select_targets({raw: target}, rows))

    def test_file_queue_balances_recent_and_old_repos_and_preserves_path_rank(self):
        targets = {
            'a-readme': {**self.target, 'parent': 'old', 'priority': '2026-01', 'rank': 1},
            'b-poc': {**self.target, 'parent': 'old', 'priority': '2026-01', 'rank': 0},
            'c-poc': {**self.target, 'parent': 'new', 'priority': '2026-10', 'rank': 0},
        }
        self.assertEqual(archive.select_targets(targets, {}, capture=True), ['c-poc', 'b-poc', 'a-readme'])

    def test_fresh_repo_files_are_not_stranded_behind_other_repositories(self):
        targets = {f'old-{i}': {**self.target, 'parent': f'old-repo-{i}', 'priority': '2026-01'}
                   for i in range(100)}
        targets.update({f'fresh-{i}': {**self.target, 'parent': 'fresh-repo',
                                      'priority': '2026-12', 'rank': i}
                        for i in range(4)})
        selected = archive.select_targets(targets, {}, capture=True)
        self.assertEqual(selected[:5], ['fresh-0', 'old-0', 'fresh-1', 'fresh-2', 'fresh-3'])
        self.assertEqual(len(selected), len(targets))

    def test_new_files_share_capture_slots_with_stale_recaptures(self):
        targets = {f'new-{i}': {**self.target, 'parent': f'new-repo-{i}'} for i in range(200)}
        rows = {}
        for i in range(8):
            key = f'stale-{i}'
            targets[key] = {**self.target, 'parent': 'shared-repo',
                            'recapture_after': archive.after(86400)}
            rows[key] = {'snapshot': snapshot(), 'recapture_after': archive.after(-86400),
                         'next_check_at': archive.after(86400)}
        selected = archive.select_targets(targets, rows, capture=True)
        self.assertTrue(all(key.startswith('new-') for key in selected[:3]))
        self.assertEqual(selected[3], 'stale-0')
        self.assertEqual(sum(key.startswith('new-') for key in selected[:16]), 12)
        self.assertEqual(sum(key.startswith('stale-') for key in selected[:16]), 4)
        self.assertEqual(len(selected), len(targets))

    def test_short_cooldown_resumes_within_the_same_batch(self):
        clock, visited = [0.0], []
        base = datetime.now(timezone.utc).replace(microsecond=0)
        def process(key, target, rows, client, **kwargs):
            visited.append(clock[0])
            rows[key] = {**target, 'status': 'not-found'}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'control.json').write_text(json.dumps({'retry_after': (base + timedelta(seconds=5)).strftime('%Y-%m-%dT%H:%M:%SZ')}))
            with patch.object(archive, 'inventory', return_value={URL: self.target}), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', return_value=3), \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(archive, 'now', side_effect=lambda: (base + timedelta(seconds=clock[0])).strftime('%Y-%m-%dT%H:%M:%SZ')), \
                    patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(archive.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', str(path), '--limit', '1', '--max-seconds', '20']):
                self.assertEqual(archive.main(), 0)
            self.assertEqual(visited, [5])

    def test_batch_stops_submitting_while_pending_jobs_drain(self):
        clock, visited = [0.0], []
        def process(key, target, rows, client, *, allow_submit, **kwargs):
            visited.append((key, allow_submit))
            if len(visited) == 1:
                rows[key] = {**target, 'job_id': 'job-1', 'submitted_at': archive.now(), 'status': 'pending'}
                clock[0] = 15
            else:
                rows[key] = {**target, 'status': 'available', 'snapshot': snapshot(target['original'])}
        with tempfile.TemporaryDirectory() as directory:
            targets = {k: {**self.target, 'original': k} for k in (URL, URL + '-other')}
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', return_value=3), \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', directory, '--max-seconds', '20']):
                self.assertEqual(archive.main(), 0)
        self.assertEqual(len(visited), 2)
        self.assertEqual(visited[0], (visited[1][0], True))
        self.assertFalse(visited[1][1])

    def test_replay_backoff_keeps_completed_jobs_without_blocking_new_files(self):
        self.client.replay_retry_after = archive.after(900)
        self.rows[URL] = {**self.target, 'job_id': 'job-1', 'submitted_at': archive.now()}
        self.client.status.return_value = {'status': 'success', 'timestamp': snapshot()['timestamp'], 'original_url': URL}
        with patch.object(archive, 'verify_snapshot') as verify:
            archive.process(URL, self.target, self.rows, self.client, capture=True)
        verify.assert_not_called()
        self.assertIn('candidate', self.rows[URL])
        self.assertNotIn('job_id', self.rows[URL])
        self.assertFalse(archive.valid_snapshot(self.rows[URL]))
        target = {**self.target, 'original': URL + '-file', 'parent': URL}
        archive.process(target['original'], target, self.rows, self.client, capture=True)
        self.client.submit.assert_called_once_with(target['original'], retry=False)

    def test_failures_on_independent_endpoints_do_not_trip_capture_breaker(self):
        client = archive.Client()
        for i in range(4):
            client.operation = 'replay'
            client.failure(str(i), archive.ArchiveError('replay-URLError'))
        client.operation = 'capture'
        self.assertEqual(client.failure('new', archive.ArchiveError('transport-TimeoutError')).cooldown, 0)

    def test_lookup_respects_capture_throttle_before_replaying_candidates(self):
        client = archive.Client()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            retry = archive.after(600)
            (path / 'control.json').write_text(json.dumps({'retry_after': retry, 'reason': 'http-429'}))
            with patch.object(client, 'lookup', return_value=snapshot()), patch.object(archive, 'verify_snapshot') as verify:
                archive.lookup_pages({URL: self.target}, self.rows, client, path, 1, 10)
            verify.assert_not_called()
            row = archive.load_records(path)[URL]
            self.assertIn('candidate', row)
            self.assertEqual(row['next_check_at'], retry)
            self.assertFalse(archive.valid_snapshot(row))

    def test_throttling_slows_submissions_across_restarts(self):
        intervals = []
        def process(key, target, rows, client, *, capture, directory=None, allow_submit=True):
            rows[key] = {**target, 'status': 'retry'}
            client.operation = 'capture'
            intervals.append(client.interval)
            raise archive.ArchiveError('http-429', cooldown=600)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            control = path / 'control.json'
            control.write_text(json.dumps({'retry_after': archive.after(-1), 'reason': 'http-429', 'capture_interval': 30}))
            with patch.object(archive, 'inventory', return_value={URL: self.target}), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', return_value=3) as capacity, \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', str(path), '--limit', '1', '--max-seconds', '2']):
                self.assertEqual(archive.main(), 0)
                state = json.loads(control.read_text())
                self.assertEqual(intervals, [30])
                self.assertEqual(state['capture_interval'], 60)
                self.assertGreater(state['retry_after'], archive.after(590))
                capacity.reset_mock()
                self.assertEqual(archive.main(), 0)
                capacity.assert_not_called()

    def test_newer_negative_checkpoint_cannot_discard_a_verified_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            source, destination = Path(directory) / 'source', Path(directory) / 'destination'
            archive.save_records({URL: {**self.target, 'snapshot': snapshot(), 'checked_at': '2026-10-21T10:00:00Z'}}, {URL}, source)
            archive.save_records({URL: {**self.target, 'status': 'retry', 'checked_at': '2026-10-21T11:00:00Z'}}, {URL}, destination)
            with patch.object(sys, 'argv', ['archive_pocs', '--directory', str(destination), '--merge-from', str(source)]):
                archive.main()
            self.assertTrue(archive.valid_snapshot(archive.load_records(destination)[URL]))

    def test_checkpoint_merge_keeps_slower_pacing_with_equal_cooldowns(self):
        with tempfile.TemporaryDirectory() as directory:
            source, destination = Path(directory) / 'source', Path(directory) / 'destination'
            source.mkdir()
            destination.mkdir()
            state = {'retry_after': archive.after(300), 'reason': 'http-429'}
            (source / 'control.json').write_text(json.dumps({**state, 'capture_interval': 60}))
            (destination / 'control.json').write_text(json.dumps({**state, 'capture_interval': 30}))
            with patch.object(sys, 'argv', ['archive_pocs', '--directory', str(destination), '--merge-from', str(source)]):
                archive.main()
            self.assertEqual(json.loads((destination / 'control.json').read_text())['capture_interval'], 60)

    def test_checkpoint_merge_keeps_newer_healthy_pacing(self):
        with tempfile.TemporaryDirectory() as directory:
            source, destination = Path(directory) / 'source', Path(directory) / 'destination'
            source.mkdir()
            destination.mkdir()
            state = {'retry_after': archive.after(300), 'reason': 'http-429'}
            (source / 'control.json').write_text(json.dumps({**state, 'capture_interval': 45, 'pacing_updated_at': '2026-10-22T00:00:00Z'}))
            (destination / 'control.json').write_text(json.dumps({**state, 'capture_interval': 60, 'pacing_updated_at': '2026-10-21T00:00:00Z'}))
            with patch.object(sys, 'argv', ['archive_pocs', '--directory', str(destination), '--merge-from', str(source)]):
                archive.main()
            merged = json.loads((destination / 'control.json').read_text())
            self.assertEqual(merged['capture_interval'], 45)
            self.assertEqual(merged['retry_after'], state['retry_after'])

    def test_checkpoint_merge_preserves_capacity_and_global_backoffs_independently(self):
        with tempfile.TemporaryDirectory() as directory:
            source, destination = Path(directory) / 'source', Path(directory) / 'destination'
            source.mkdir()
            destination.mkdir()
            incoming = {'retry_after': archive.after(600), 'capacity_retry_after': archive.after(60),
                        'capture_retry_after': archive.after(1800), 'reason': 'http-429'}
            existing = {'retry_after': archive.after(30), 'capacity_retry_after': archive.after(900),
                        'capture_retry_after': archive.after(60)}
            (source / 'control.json').write_text(json.dumps(incoming))
            (destination / 'control.json').write_text(json.dumps(existing))
            with patch.object(sys, 'argv', ['archive_pocs', '--directory', str(destination), '--merge-from', str(source)]):
                self.assertEqual(archive.main(), 0)
            merged = json.loads((destination / 'control.json').read_text())
            self.assertEqual(merged['capacity_retry_after'], existing['capacity_retry_after'])
            self.assertEqual(merged['capture_retry_after'], incoming['capture_retry_after'])
            self.assertEqual(merged['retry_after'], incoming['retry_after'])
            self.assertEqual(merged['reason'], 'http-429')

    def test_healthy_captures_gradually_restore_pacing_without_reusing_credit(self):
        intervals = []
        def process(key, target, rows, client, **kwargs):
            intervals.append(client.interval)
            rows[key] = {**target, 'status': 'not-found'}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            rows = {URL + str(i): {**self.target, 'original': URL + str(i), 'parent': URL,
                                   'submitted_at': archive.after(-300), 'status': 'available', 'snapshot': snapshot(URL + str(i))}
                    for i in range(10)}
            archive.save_records(rows, set(rows), path)
            control = path / 'control.json'
            control.write_text(json.dumps({'retry_after': archive.after(-600), 'reason': 'http-429', 'capture_interval': 60}))
            with patch.object(archive, 'inventory', return_value={URL: self.target}), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', return_value=3), \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', str(path), '--limit', '1', '--max-seconds', '20']):
                archive.main()
                archive.main()
            self.assertEqual(intervals, [45, 45])
            self.assertEqual(json.loads(control.read_text())['capture_interval'], 45)

    def test_lookup_cooldown_does_not_block_pinned_source_submissions(self):
        self.client.lookup_retry_after = archive.after(300)
        target = {**self.target, 'parent': URL + '/parent'}
        archive.process(URL, target, self.rows, self.client, capture=True)
        self.client.submit.assert_called_once()
        self.client.lookup.assert_not_called()

    def test_files_only_lookup_cooldown_keeps_slots_for_replay(self):
        prefix = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/'
        targets = {prefix + f'file-{i}.py': {'original': prefix + f'file-{i}.py',
                                            'parent': URL, 'cves': [CVE], 'priority': '', **RAW_PROOF}
                   for i in range(151)}
        replay = prefix + 'replay.py'
        targets[replay] = {'original': replay, 'parent': URL, 'cves': [CVE],
                           'priority': '', **RAW_PROOF}
        old = snapshot(replay)
        old.pop('blob')
        rows = {replay: {**targets[replay], 'snapshot': old, 'proof_required': BLOB}}

        def verify(snap, *args, **kwargs):
            snap['blob'] = BLOB
            return True

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            archive.save_records(rows, {replay}, path)
            (path / 'lookup-control.json').write_text(json.dumps({'retry_after': archive.after(3600)}))
            replay_control = path / 'replay-control.json'
            replay_control.write_text(json.dumps({'retry_after': archive.after(3600)}))
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('', '')), \
                    patch.object(archive.Client, 'lookup') as lookup, \
                    patch.object(archive, 'verify_snapshot', side_effect=verify) as verified, \
                    patch.object(sys, 'argv', ['archive_pocs', '--files-only', '--directory', directory,
                                               '--limit', '150', '--max-seconds', '5']), \
                    patch('sys.stdout', new_callable=io.StringIO) as output:
                self.assertEqual(archive.main(), 0)
                self.assertEqual(json.loads(output.getvalue().splitlines()[-1])['processed'], 0)
                replay_control.unlink()
                output.seek(0)
                output.truncate(0)
                self.assertEqual(archive.main(), 0)
            self.assertEqual(json.loads(output.getvalue().splitlines()[-1])['processed'], 1)
            self.assertTrue(archive.valid_snapshot(archive.load_records(path)[replay]))
            lookup.assert_not_called()
            verified.assert_called_once()

    def test_files_only_stops_counting_targets_after_lookup_failure(self):
        prefix = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/'
        targets = {prefix + f'file-{i}.py': {'original': prefix + f'file-{i}.py',
                                            'parent': URL, 'cves': [CVE], 'priority': '', **RAW_PROOF}
                   for i in range(151)}

        def fail_lookup(client, url, timestamp=''):
            client.operation = 'availability'
            raise archive.ArchiveError('http-503', cooldown=600)

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('', '')), \
                    patch.object(archive.Client, 'lookup', autospec=True, side_effect=fail_lookup) as lookup, \
                    patch.object(sys, 'argv', ['archive_pocs', '--files-only', '--directory', directory,
                                               '--limit', '150', '--max-seconds', '5']), \
                    patch('sys.stdout', new_callable=io.StringIO) as output:
                self.assertEqual(archive.main(), 1)
            processed = next(json.loads(line)['processed'] for line in output.getvalue().splitlines()
                             if line.startswith('{"processed"'))
            self.assertEqual(processed, 1)
            lookup.assert_called_once()

    def test_replay_redirect_to_another_original_is_not_a_snapshot_of_this_poc(self):
        snap = snapshot()
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.url = snap['url'].replace(snap['timestamp'] + '/', snap['timestamp'] + 'id_/') + '-other'
        opener = MagicMock()
        opener.open.return_value = response
        with patch.object(archive.request, 'build_opener', return_value=opener):
            self.assertFalse(archive.verify_snapshot(snap, URL))

    def test_looked_up_new_page_and_small_repositories_keep_capture_slots(self):
        targets = {f'file-{i}': {**self.target, 'parent': 'large'} for i in range(70)}
        targets['small'] = {**self.target, 'parent': 'small-repo'}
        targets[URL] = self.target
        targets['old'] = {**self.target, 'priority': ''}
        rows = {URL: {**self.target, 'checked_at': archive.now(), 'lookup_checked_at': archive.now()}}
        selected = archive.select_targets(targets, rows, capture=True)
        self.assertIn(URL, selected[:4])
        self.assertIn('small', selected[:4])

    def test_repeated_transport_errors_trip_a_service_breaker(self):
        client = archive.Client()
        for i in range(5):
            with patch.object(archive.time, 'monotonic', return_value=i * 90):
                result = client.failure(str(i % 3), archive.ArchiveError('transport-ConnectionResetError'))
            self.assertEqual(result.cooldown, 900 if i == 4 else 0)
        client.responded()
        self.assertEqual(client.failure('new', archive.ArchiveError('transport-TimeoutError')).cooldown, 0)

    def test_host_daily_capture_limit_is_shared_with_other_urls(self):
        row = {}
        archive.capture_failure(row, 'error:too-many-daily-captures-host')
        self.assertGreaterEqual(row['host_retry_after'], archive.after(86390))

    def test_successful_status_polls_do_not_clear_submission_failures(self):
        client = archive.Client()
        for i in range(5):
            client.operation = 'capture'
            result = client.failure(str(i), archive.ArchiveError('transport-ConnectionRefusedError'))
            self.assertEqual(result.cooldown, 900 if i == 4 else 0)
            client.operation = 'capture-status'
            client.responded()

    def test_replay_connection_failures_are_not_treated_as_http_responses(self):
        client = archive.Client()
        client.operation = 'replay'
        for i in range(5):
            result = client.failure(str(i), archive.ArchiveError('replay-RemoteDisconnected'))
        self.assertEqual(result.cooldown, 900)

    def test_availability_breaker_does_not_pause_capture_api(self):
        for operation in ('availability', 'replay'):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as directory:
                self.client.lookup_retry_after = ''
                self.client.replay_retry_after = ''
                self.client.operation = operation
                self.client.lookup.side_effect = archive.ArchiveError('service-transport-failures', cooldown=900)
                self.assertEqual(archive.lookup_pages({URL: self.target}, {}, self.client, Path(directory), 1, 10), 1)
                self.assertEqual((Path(directory) / 'lookup-control.json').exists(), operation == 'availability')
                self.assertFalse((Path(directory) / 'control.json').exists())
                self.assertEqual((Path(directory) / 'replay-control.json').exists(), operation == 'replay')

    def test_lookup_transport_failure_reports_after_checkpoint_then_recovers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            targets = {URL: self.target}
            rows = {URL: {**self.target, 'candidate': snapshot(), 'next_check_at': ''}}

            def blocked(key, target, state, client, **kwargs):
                client.operation = 'replay'
                raise archive.ArchiveError('service-transport-failures', cooldown=900)

            with patch.object(archive, 'process', side_effect=blocked):
                self.assertEqual(archive.lookup_pages(targets, rows, archive.Client(), path, 1, 10), 1)
            saved = archive.load_records(path)[URL]
            self.assertEqual((saved['status'], saved['error']), ('retry', 'service-transport-failures'))
            self.assertEqual(json.loads((path / 'replay-control.json').read_text())['reason'],
                             'service-transport-failures')

            rows[URL]['next_check_at'] = ''
            (path / 'replay-control.json').write_text(json.dumps({'retry_after': archive.after(-1)}))

            def recovered(key, target, state, client, **kwargs):
                client.operation = 'replay'
                client.succeeded()
                state[key] = {**target, 'status': 'available', 'snapshot': snapshot()}

            with patch.object(archive, 'process', side_effect=recovered):
                self.assertEqual(archive.lookup_pages(targets, rows, archive.Client(), path, 1, 10), 0)
            self.assertTrue(archive.valid_snapshot(archive.load_records(path)[URL]))
            self.assertEqual(archive.lookup_pages({}, {}, archive.Client(), path, 1, 10), 0)

    def test_lookup_503_reports_failure_after_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            client = archive.Client()
            client.operation = 'availability'
            with patch.object(client, 'lookup', side_effect=archive.ArchiveError('http-503', cooldown=600)):
                self.assertEqual(archive.lookup_pages({URL: self.target}, {}, client, path, 1, 10), 1)
            saved = archive.load_records(path)[URL]
            self.assertEqual((saved['status'], saved['error']), ('retry', 'http-503'))
            self.assertEqual(json.loads((path / 'lookup-control.json').read_text())['reason'], 'http-503')

    def test_capture_limit_exits_without_waiting_for_an_unrelated_host_cooldown(self):
        blocked = 'https://example.com/poc'
        targets = {u: {**self.target, 'original': u} for u in (URL, URL + '-other', blocked)}
        def process(key, target, rows, client, *, capture, directory=None, allow_submit=True):
            rows[key] = {**target, 'status': 'not-found'}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            archive.save_records({blocked: {**targets[blocked], 'host_retry_after': archive.after(86400)}}, {blocked}, path)
            with patch.object(archive, 'inventory', return_value=targets), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', return_value=2), \
                    patch.object(archive, 'process', side_effect=process) as visit, \
                    patch.object(archive.time, 'sleep', side_effect=AssertionError('Unexpected idle wait')), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', str(path), '--limit', '1']):
                self.assertEqual(archive.main(), 0)
                self.assertEqual(visit.call_count, 1)

    def test_capture_loop_serves_new_targets_and_keeps_candidate_backoff(self):
        pending = URL + '-pending'
        target = {**self.target, 'original': pending}
        visited = []
        def process(key, target, rows, client, *, capture, directory=None, allow_submit=True):
            visited.append(key)
            if key == pending:
                rows[key]['next_check_at'] = archive.after(3600)
                raise archive.ArchiveError('replay-URLError')
            rows[key] = {**target, 'status': 'not-found'}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            archive.save_records({pending: {**target, 'candidate': snapshot(pending), 'next_check_at': ''}}, {pending}, path)
            with patch.object(archive, 'inventory', return_value={URL: self.target, pending: target}), \
                    patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                    patch.object(archive.Client, 'capacity', return_value=2), \
                    patch.object(archive, 'process', side_effect=process), \
                    patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', str(path), '--limit', '1', '--max-seconds', '2']):
                self.assertEqual(archive.main(), 0)
            saved = archive.load_records(path)[pending]
        self.assertEqual(visited, [URL, pending])
        self.assertGreater(saved['next_check_at'], archive.after(3500))

    def test_shared_file_is_published_under_each_allowed_parent(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        other = URL + '/blob/main/poc.py'
        rows = {raw: {'original': raw, 'snapshot': snapshot(raw), 'parent': URL,
                      'parents': {URL: URL, other: other}}}
        published = archive.published_snapshots(rows, allowed={URL, other}, manifests={})
        self.assertEqual(published[URL]['files'], published[other]['files'])

    def test_reviewed_manifest_hides_unrelated_files_without_erasing_historical_captures(self):
        from archive_sources import SCAN_VERSION
        base = 'https://raw.githubusercontent.com/owner/poc/'
        poc, library, historical = [base + revision * 40 + '/' + path
                                    for revision, path in [('a', 'poc.py'), ('a', 'lib.py'), ('b', 'old-poc.py')]]
        rows = {key: {'original': key, 'snapshot': snapshot(key), 'parent': URL, 'cves': [CVE]}
                for key in (poc, library, historical)}
        manifest = {URL: {'complete': True, 'scan_version': SCAN_VERSION, 'revision': 'a' * 40,
                          'files': [{'path': 'poc.py'}]}}
        published = archive.published_snapshots(rows, allowed={URL}, manifests=manifest)
        self.assertEqual({r['original'] for r in published[URL]['files']}, {poc, historical})
        self.assertNotIn(library, published)
        self.assertTrue(archive.valid_snapshot(rows[library]))

    def test_rejected_unchanged_blob_at_older_revision_stays_hidden(self):
        from archive_sources import SCAN_VERSION
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'b' * 40 + '/lib.py'
        rows = {raw: {'original': raw, 'parent': URL, 'expected_blobs': ['c' * 40], 'snapshot': snapshot(raw)}}
        manifests = {URL: {'complete': True, 'scan_version': SCAN_VERSION, 'revision': 'a' * 40,
                           'files': [{'path': 'poc.py', 'oid': 'd' * 40}],
                           'checked_oids': {'lib.py': 'c' * 40, 'poc.py': 'd' * 40}}}
        self.assertEqual(archive.published_snapshots(rows, {URL}, manifests=manifests), {})
        self.assertEqual(archive.published_snapshots(rows, {URL}, manifests=manifests,
                                                     raw_oids={archive.identity(raw): BLOB}), {})

    def test_exact_oid_conflicting_with_selected_manifest_file_stays_hidden(self):
        from archive_sources import SCAN_VERSION
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        row = {'original': raw, 'parent': URL, 'cves': [CVE], 'snapshot': snapshot(raw)}
        manifests = {URL: {'complete': True, 'scan_version': SCAN_VERSION, 'revision': 'a' * 40,
                           'files': [{'path': 'poc.py', 'oid': 'd' * 40, 'cves': [CVE]}]}}
        self.assertEqual(archive.published_snapshots({raw: row}, {URL}, manifests=manifests,
                                                     raw_oids={archive.identity(raw): BLOB}), {})

    def test_review_integrity_failure_blocks_exact_raw_capture(self):
        revision, path = 'a' * 40, 'poc.zip'
        parent = f'{URL}/blob/{revision}/{path}'
        raw = f'https://raw.githubusercontent.com/owner/poc/{revision}/{path}'
        row = {'original': raw, 'parent': parent, 'cves': [CVE],
               'expected_blobs': [BLOB], 'strict_blobs': True, 'snapshot': snapshot(raw)}
        for reason in archive.REVIEW_INTEGRITY_FAILURES:
            with self.subTest(reason=reason):
                manifests = {parent: {'repository': 'owner/poc', 'revision': revision,
                                      'failed_paths': {path: reason}}}
                raw_oids = {raw: BLOB}
                self.assertEqual(archive.source_selection(row, parent, manifests, raw_oids), {})
                self.assertEqual(archive.published_snapshots(
                    {raw: row}, {parent}, manifests=manifests, raw_oids=raw_oids), {})

    def test_selected_manifest_oid_rejects_stale_capture_without_raw_oid(self):
        from archive_sources import SCAN_VERSION
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        row = {'original': raw, 'parent': URL, 'cves': [CVE],
               'expected_blobs': [BLOB], 'strict_blobs': True, 'snapshot': snapshot(raw)}
        manifests = {URL: {'complete': True, 'scan_version': SCAN_VERSION, 'revision': 'a' * 40,
                           'files': [{'path': 'poc.py', 'oid': 'd' * 40, 'cves': [CVE]}]}}
        self.assertEqual(archive.published_snapshots({raw: row}, {URL}, manifests=manifests,
                                                     raw_oids={}), {})
        self.dead.return_value = True
        with patch.object(archive, 'eligible_ledger', return_value=[{'cve': CVE, 'url': URL}]), \
                patch.object(archive, 'load_source_manifests', return_value=manifests), \
                patch.object(archive, 'load_raw_oids', return_value={}):
            self.assertFalse(archive.archived_fallbacks({raw: row}).get(CVE))

    def test_stats_count_only_publishable_snapshots_without_losing_historical_files(self):
        from archive_sources import SCAN_VERSION
        base = 'https://raw.githubusercontent.com/owner/poc/'
        poc, library, historical = [base + revision * 40 + '/' + path
                                    for revision, path in [('a', 'poc.py'), ('a', 'lib.py'), ('b', 'old-poc.py')]]
        excluded = URL + '-excluded'
        excluded_raw = 'https://raw.githubusercontent.com/owner/poc-excluded/' + 'a' * 40 + '/tool.py'
        rows = {key: {'original': key, 'snapshot': snapshot(key), 'parent': URL, 'cves': [CVE]}
                for key in (poc, library, historical)}
        rows[historical]['job_id'] = 'historical-recapture'
        rows.update({URL: {**self.target, 'snapshot': snapshot()},
                     excluded: {'original': excluded, 'snapshot': snapshot(excluded)},
                     excluded_raw: {'original': excluded_raw, 'snapshot': snapshot(excluded_raw), 'parent': excluded}})
        manifests = {URL: {'complete': True, 'scan_version': SCAN_VERSION, 'revision': 'a' * 40,
                           'files': [{'path': 'poc.py'}]}}
        original = copy.deepcopy(rows)
        with patch.object(archive, 'load_records', return_value=rows), \
                patch.object(archive, 'inventory', return_value={URL: self.target, poc: rows[poc], library: rows[library]}), \
                patch.object(archive, 'eligible_ledger', return_value=[{'url': URL, 'cve': CVE}]), \
                patch.object(archive, 'load_source_manifests', return_value=manifests), \
                patch.object(sys, 'argv', ['archive_pocs', '--stats']), \
                patch('sys.stdout', new_callable=io.StringIO) as output:
            self.assertEqual(archive.main(), 0)
        stats = json.loads(output.getvalue())
        self.assertEqual((stats['verified_pages'], stats['verified_files']), (1, 2))
        self.assertEqual((stats['source_files'], stats['resumed_files']), (2, 1))
        self.assertEqual(stats['verified_target_files'], 1)
        self.assertEqual({row['original'] for row in archive.published_snapshots(
            rows, {URL}, manifests=manifests, release_rows=[{'url': URL, 'cve': CVE}])[URL]['files']},
            {poc, historical})
        self.assertEqual(rows, original)

    def test_large_legacy_manifest_waits_for_rescan_before_queuing_files(self):
        from archive_sources import MIN_SCAN_VERSION
        manifest = {URL: {'scan_version': MIN_SCAN_VERSION - 1, 'candidate_files': 101, 'repository': 'owner/poc',
                          'revision': 'a' * 40, 'files': [{'path': 'library.py', 'oid': 'b' * 40}]}}
        with patch.object(archive, 'eligible_ledger', return_value=[{'url': URL, 'cve': CVE}]), \
                patch.object(archive, 'load_source_manifests', return_value=manifest):
            self.assertEqual(set(archive.inventory()), {URL})

        manifest[URL]['scan_version'] = MIN_SCAN_VERSION
        with patch.object(archive, 'eligible_ledger', return_value=[{'url': URL, 'cve': CVE}]), \
                patch.object(archive, 'load_source_manifests', return_value=manifest):
            self.assertEqual(len(archive.inventory()), 2)

    def test_completed_capture_verification_is_not_starved_by_new_jobs(self):
        saved, active = URL + '-saved', URL + '-active'
        targets = {key: {**self.target, 'original': key} for key in (URL, saved, active)}
        rows = {saved: {**targets[saved], 'candidate': snapshot(saved), 'next_check_at': archive.after(-3600)},
                active: {**targets[active], 'job_id': 'job-1', 'submitted_at': archive.now(), 'next_check_at': archive.after(-10)}}
        for slots in (3, 0):
            visited, clock = [], [100.0]
            def process(key, target, state, client, **kwargs):
                visited.append(key)
                clock[0] += 30
                state[key] = {**target, 'status': 'available', 'next_check_at': archive.after(3600)}
            with self.subTest(slots=slots), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                archive.save_records(rows, set(rows), path)
                with patch.object(archive, 'inventory', return_value=targets), \
                        patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                        patch.object(archive.Client, 'capacity', side_effect=lambda: slots if not visited else 3), \
                        patch.object(archive, 'process', side_effect=process), \
                        patch.object(archive.time, 'monotonic', side_effect=lambda: clock[0]), \
                        patch.object(sys, 'argv', ['archive_pocs', '--capture', '--directory', str(path), '--limit', '1', '--max-seconds', '120']):
                    self.assertEqual(archive.main(), 0)
            self.assertEqual(visited[0], active)
            self.assertIn(saved, visited)

    def test_replay_rejects_login_shells_errors_and_external_redirects(self):
        snap = snapshot()
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.url = snap['url'].replace(snap['timestamp'] + '/', snap['timestamp'] + 'id_/')
        response.headers = {'Content-Type': 'text/html'}
        opener = MagicMock()
        opener.open.return_value = response
        with patch.object(archive.request, 'build_opener', return_value=opener):
            for body in (b'', b'<title>404 Not Found</title>', b'<title>Sign in to GitHub</title>'):
                response.read.return_value = body
                self.assertFalse(archive.verify_snapshot(copy.deepcopy(snap), URL))
                self.assertFalse(archive.verify_snapshot(copy.deepcopy(snap), 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'))
            response.read.return_value = b'<title>PoC for CVE-2026-4044</title><article>research</article>'
            self.assertTrue(archive.verify_snapshot(snap, URL))
            self.assertFalse(archive.verify_snapshot(snap, 'https://hackerone.com/reports/1234'))
        redirect = archive.ReplayRedirect()
        self.assertIsNone(redirect.redirect_request(None, None, 302, '', {}, 'http://127.0.0.1/private'))
        self.assertIsNone(archive.NoRedirect().redirect_request(None, None, 302, '', {}, 'https://archive.org/'))

    def test_short_raw_replay_must_match_its_known_blob(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        snap = snapshot(raw)
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.url = snap['url'].replace(snap['timestamp'] + '/', snap['timestamp'] + 'id_/')
        response.headers = {'Content-Type': 'text/plain'}
        response.read.return_value = b'Service unavailable'
        opener = MagicMock()
        opener.open.return_value = response
        good = b'print("poc")\n'
        digest = archive.hashlib.sha1(b'blob ' + str(len(good)).encode() + b'\0' + good).hexdigest()
        with patch.object(archive.request, 'build_opener', return_value=opener):
            self.assertFalse(archive.verify_snapshot(snap, raw, [digest], strict_blobs=True))
            response.read.return_value = good
            self.assertTrue(archive.verify_snapshot(snap, raw, [digest], strict_blobs=True))
        self.assertEqual(snap['blob'], digest)

    def test_raw_target_uses_exact_manifest_blob_not_a_sibling_fingerprint(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        sibling = 'b' * 40
        exact = 'c' * 40
        ledger = [{'url': URL, 'cve': CVE, 'head': 'a' * 40, 'sha': 'a' * 40,
                   'commit_verified': True, 'history_paths': ['small.py'], 'blobs': [sibling]}]
        manifest = {URL: {'scan_version': 3, 'repository': 'owner/poc', 'revision': 'a' * 40,
                          'files': [{'path': 'small.py', 'oid': exact, 'cves': [CVE]}]}}
        with patch.object(archive, 'eligible_ledger', return_value=ledger), \
                patch.object(archive, 'load_source_manifests', return_value=manifest):
            target = archive.inventory()[raw]
        self.assertEqual(target['expected_blobs'], [exact])
        self.assertTrue(target['strict_blobs'])

    def test_new_history_target_uses_its_introduction_blob(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        ledger = [{'url': URL, 'cve': CVE, 'sha': 'a' * 40, 'commit_verified': True,
                   'history_paths': ['small.py'], 'history_blobs': {'small.py': BLOB}}]
        with patch.object(archive, 'eligible_ledger', return_value=ledger), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'load_raw_oids', return_value={}):
            target = archive.inventory()[raw]
        self.assertEqual(archive.exact_blob(target), BLOB)

    def test_legacy_history_target_uses_sharded_raw_oid_proof(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        ledger = [{'url': URL, 'cve': CVE, 'sha': 'a' * 40, 'commit_verified': True,
                   'history_paths': ['small.py']}]
        with patch.object(archive, 'eligible_ledger', return_value=ledger), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'load_raw_oids', return_value={raw: BLOB}):
            target = archive.inventory()[raw]
        self.assertEqual(archive.exact_blob(target), BLOB)

    def test_exact_raw_oid_supersedes_conflicting_historical_and_manifest_oids(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        stale = 'b' * 40
        ledger = [{'url': URL, 'cve': CVE, 'sha': 'a' * 40, 'commit_verified': True,
                   'history_paths': ['small.py'], 'history_blobs': {'small.py': stale}}]
        manifest = {URL: {'scan_version': 6, 'repository': 'owner/poc', 'revision': 'a' * 40,
                          'files': [{'path': 'small.py', 'oid': stale, 'cves': [CVE]}]}}
        with patch.object(archive, 'eligible_ledger', return_value=ledger), \
                patch.object(archive, 'load_source_manifests', return_value=manifest), \
                patch.object(archive, 'load_raw_oids', return_value={raw: BLOB}):
            target = archive.inventory()[raw]
        self.assertEqual(archive.exact_blob(target), BLOB)
        self.assertEqual(target['expected_blobs'], [BLOB])

    def test_merged_oid_conflict_blocks_stale_proof_and_reenters_backfill(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        ledger = [{'url': URL, 'cve': CVE, 'sha': 'a' * 40, 'commit_verified': True,
                   'history_paths': ['small.py'], 'history_blobs': {'small.py': BLOB}}]
        manifest = {URL: {'scan_version': 6, 'repository': 'owner/poc', 'revision': 'a' * 40,
                          'files': [{'path': 'small.py', 'oid': BLOB, 'cves': [CVE]}]}}
        row = {'original': raw, 'parent': URL, 'cves': [CVE], **RAW_PROOF, 'snapshot': snapshot(raw)}
        with tempfile.TemporaryDirectory() as destination, tempfile.TemporaryDirectory() as incoming:
            current, other = Path(destination), Path(incoming)
            archive.save_raw_oid_records({raw: {'oid': BLOB, 'checked_at': archive.now()}}, {raw}, current / 'raw-oids')
            archive.save_raw_oid_records({raw: {'oid': 'b' * 40, 'checked_at': archive.now()}}, {raw}, other / 'raw-oids')
            with patch.object(sys, 'argv', ['archive_pocs', '--directory', destination, '--merge-from', incoming]):
                self.assertEqual(archive.main(), 0)
            stale = archive.after(-3600)
            archive.save_raw_oid_records({raw: {'oid': BLOB, 'checked_at': stale, 'recovered_at': stale}},
                                         {raw}, other / 'raw-oids')
            with patch.object(sys, 'argv', ['archive_pocs', '--directory', destination, '--merge-from', incoming]):
                self.assertEqual(archive.main(), 0)
            raw_oids = archive.load_raw_oids(current / 'raw-oids')
        self.assertEqual(raw_oids, {raw: None})
        self.assertEqual(archive.published_snapshots({raw: row}, {URL}, manifests=manifest, raw_oids=raw_oids), {})
        self.assertEqual(archive.source_selection(row, URL, manifest, raw_oids), {})
        with patch.object(archive, 'eligible_ledger', return_value=ledger), \
                patch.object(archive, 'load_source_manifests', return_value=manifest), \
                patch.object(archive, 'load_raw_oids', return_value=raw_oids):
            self.assertIsNone(archive.exact_blob(archive.inventory()[raw]))
            self.assertFalse(archive.archived_fallbacks({raw: row}).get(CVE))

    def test_new_exact_raw_oid_hides_stale_capture_until_matching_bytes_are_verified(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        stale = 'b' * 40
        old = snapshot(raw, stamp='20261211000000')
        old['blob'] = stale
        row = {'original': raw, 'parent': URL, 'cves': [CVE],
               'expected_blobs': [stale], 'strict_blobs': True, 'snapshot': old}
        self.assertEqual(archive.published_snapshots({raw: row}, {URL}, manifests={}, raw_oids={raw: BLOB}), {})
        self.dead.return_value = True
        with patch.object(archive, 'eligible_ledger', return_value=[{'cve': CVE, 'url': URL}]), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'load_raw_oids', return_value={raw: BLOB}):
            self.assertFalse(archive.archived_fallbacks({raw: row}).get(CVE))
            current = snapshot(raw, stamp='20261212000000')
            row['latest_snapshot'] = current
            published = archive.published_snapshots({raw: row}, {URL}, manifests={}, raw_oids={raw: BLOB})
            self.assertEqual(published[raw]['url'], current['url'])
            self.assertEqual(published[URL]['files'][0]['url'], current['url'])
            self.assertEqual(archive.archived_fallbacks({raw: row})[CVE], [('poc', current['url'])])

    def test_unproven_raw_capture_stays_hidden_but_legacy_strict_proof_remains_live(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        unproven = snapshot(raw)
        unproven.pop('blob')
        row = {'original': raw, 'parent': URL, 'cves': [CVE], 'snapshot': unproven}
        self.assertEqual(archive.published_snapshots({raw: row}, {URL}, manifests={}, raw_oids={}), {})
        row.update(RAW_PROOF)
        self.assertIn(URL, archive.published_snapshots({raw: row}, {URL}, manifests={}, raw_oids={}))
        row['proof_required'] = BLOB
        self.assertEqual(archive.published_snapshots({raw: row}, {URL}, manifests={}, raw_oids={}), {})

    def test_newly_inherited_oid_replays_existing_capture_before_publication(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        unproven = snapshot(raw)
        unproven.pop('blob')
        rows = {raw: {'original': raw, 'parent': URL, 'cves': [CVE], 'snapshot': unproven}}
        target = {**rows[raw], **RAW_PROOF, 'priority': archive.now()}

        def verify(snap, *args, **kwargs):
            snap['blob'] = BLOB
            return True

        with patch.object(archive, 'verify_snapshot', side_effect=verify):
            archive.process(raw, target, rows, self.client, capture=False)
        self.client.submit.assert_not_called()
        self.assertEqual(rows[raw]['snapshot']['blob'], BLOB)
        self.assertNotIn('proof_required', rows[raw])
        self.assertIn(URL, archive.published_snapshots(rows, {URL}, manifests={}, raw_oids={}))

    def test_checkpoint_merge_prefers_capture_specific_blob_proof(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        proven = snapshot(raw)
        unproven = dict(proven)
        unproven.pop('blob')
        winner = {'original': raw, **RAW_PROOF, 'snapshot': unproven, 'proof_required': BLOB}
        archive.merge_verified_snapshots(winner, {'original': raw, **RAW_PROOF, 'snapshot': proven})
        self.assertEqual(winner['snapshot']['blob'], BLOB)
        self.assertNotIn('proof_required', winner)

    def test_checkpoint_merge_retains_middle_capture_with_blob_proof(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        early = snapshot(raw, stamp='20261210120000')
        proven = snapshot(raw, stamp='20261211120000')
        late = snapshot(raw, stamp='20261212120000')
        early.pop('blob')
        late.pop('blob')
        winner = {'original': raw, **RAW_PROOF, 'snapshot': early, 'latest_snapshot': proven}

        archive.merge_verified_snapshots(winner, {'original': raw, 'snapshot': late})

        self.assertEqual(winner['snapshot'], proven)
        self.assertEqual(winner['latest_snapshot'], late)
        self.assertEqual(archive.best_publishable_snapshot(winner), proven)

    def test_checkpoint_merge_requeues_available_row_without_a_valid_capture(self):
        winner = {'original': URL, 'status': 'available',
                  'next_check_at': '2027-01-01T00:00:00Z'}
        archive.merge_verified_snapshots(winner, {'original': URL})
        self.assertEqual(winner['status'], 'retry')
        self.assertEqual(winner['next_check_at'], '')
        self.assertIn(URL, archive.select_targets({URL: {'original': URL, 'priority': archive.now()}},
                                                  {URL: winner}))

    def test_merge_does_not_transfer_strict_proof_to_a_later_unstamped_capture(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        proven = snapshot(raw, stamp='20261210120000')
        legacy = snapshot(raw, stamp='20261211120000')
        legacy.pop('blob')
        winner = {'original': raw, **RAW_PROOF, 'snapshot': proven}
        archive.merge_verified_snapshots(winner, {'original': raw, 'snapshot': legacy})
        self.assertEqual(winner['proof_required'], BLOB)
        self.assertEqual(archive.best_publishable_snapshot(winner), proven)
        self.assertEqual(winner['latest_snapshot'], legacy)
        archive.merge_verified_snapshots(winner, {'snapshot': {**legacy, 'blob': BLOB}})
        self.assertNotIn('proof_required', winner)
        self.assertEqual(archive.best_publishable_snapshot(winner)['url'], legacy['url'])

    def test_failed_legacy_replay_is_not_reused_before_a_fresh_submission(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        legacy = snapshot(raw)
        legacy.pop('blob')
        target = {'original': raw, 'parent': URL, 'cves': [CVE], **RAW_PROOF}
        rows = {raw: {'original': raw, 'parent': URL, 'cves': [CVE], 'snapshot': legacy}}
        with patch.object(archive, 'verify_snapshot', return_value=False) as verify:
            archive.process(raw, target, rows, self.client, capture=False)
            self.assertEqual(rows[raw]['rejected_replay'], {'url': legacy['url'], 'oid': BLOB})
            self.assertEqual(archive.select_targets({raw: target}, rows, capture=True), [])
            rows[raw]['next_check_at'] = ''
            archive.process(raw, target, rows, self.client, capture=True)
            verify.assert_called_once()
        self.client.submit.assert_called_once_with(raw, retry=True)

    def test_expired_replay_is_not_reselected_before_a_fresh_submission(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.py'
        target = {'original': raw, 'parent': URL, 'cves': [CVE], 'priority': '', **RAW_PROOF}
        expired = snapshot(raw)
        expired.pop('blob')
        row = {**target, 'snapshot': expired, 'proof_required': BLOB,
               'expired_capture': expired['timestamp'], 'next_check_at': archive.after(3600)}
        rows = {raw: row}
        self.assertEqual(archive.select_targets({raw: target}, rows, capture=True), [])
        with patch.object(archive, 'verify_snapshot') as verify:
            archive.process(raw, target, rows, self.client, capture=True)
        verify.assert_not_called()
        self.client.submit.assert_called_once_with(raw, retry=True)

    def test_slash_aliased_legacy_capture_loads_but_is_not_published_or_counted(self):
        page = 'https://example.com/blog/post'
        row = {'original': page, 'snapshot': snapshot(page + '/')}
        self.assertFalse(archive.equivalent(page, page + '/'))
        self.assertTrue(archive.equivalent(URL, URL + '/'))
        self.assertFalse(archive.equivalent(URL + '/blob/main/poc.py', URL + '/blob/main/poc.py/'))
        with tempfile.TemporaryDirectory() as directory:
            archive.save_records({page: row}, {page}, Path(directory))
            loaded = archive.load_records(Path(directory))
            self.assertEqual(loaded[page], row)
        self.assertFalse(archive.valid_snapshot(row))
        self.assertEqual(archive.published_snapshots(loaded, {page}, manifests={}, raw_oids={}), {})
        target = {'original': page, 'cves': [CVE]}
        with patch.object(archive, 'load_records', return_value=loaded), \
                patch.object(archive, 'inventory', return_value={page: target}), \
                patch.object(archive, 'eligible_ledger', return_value=[{'url': page, 'cve': CVE}]), \
                patch.object(archive, 'load_source_manifests', return_value={}), \
                patch.object(archive, 'load_raw_oids', return_value={}), \
                patch.object(sys, 'argv', ['archive_pocs', '--stats']), \
                patch('sys.stdout', new_callable=io.StringIO) as output:
            self.assertEqual(archive.main(), 0)
        self.assertEqual(json.loads(output.getvalue())['verified_pages'], 0)

    def test_persistent_service_failures_fail_files_only_and_availability_batches(self):
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/small.py'
        file_target = {'original': raw, 'parent': URL, 'cves': [CVE], **RAW_PROOF}
        cases = [(['--files-only'], raw, file_target, 'replay', 'replay-control.json',
                  'service-transport-failures', 900),
                 (['--files-only'], raw, file_target, 'replay', 'replay-control.json',
                  'replay-http-503', 600),
                 (['--capture'], URL, self.target, 'availability', 'lookup-control.json',
                  'service-transport-failures', 900)]
        for flags, key, target, operation, control, reason, cooldown in cases:
            with self.subTest(operation=operation, reason=reason), tempfile.TemporaryDirectory() as directory:
                row = {**target, 'candidate': snapshot(raw), 'next_check_at': ''} if operation == 'replay' else dict(target)
                archive.save_records({key: row}, {key}, Path(directory))

                def blocked(key, target, rows, client, **kwargs):
                    client.operation = operation
                    raise archive.ArchiveError(reason, cooldown=cooldown)

                with patch.object(archive, 'inventory', return_value={key: target}), \
                        patch.object(archive, 'credentials', return_value=('dummy', 'dummy')), \
                        patch.object(archive.Client, 'capacity', return_value=1), \
                        patch.object(archive, 'process', side_effect=blocked), \
                        patch.object(sys, 'argv', ['archive_pocs', *flags, '--directory', directory,
                                                   '--limit', '1', '--max-seconds', '2']):
                    self.assertEqual(archive.main(), 1)
                saved = archive.load_records(Path(directory))[key]
                self.assertEqual(saved['error'], reason)
                self.assertEqual(json.loads((Path(directory) / control).read_text())['reason'], reason)

    def test_gzip_replay_is_decoded_before_content_and_hash_validation(self):
        response = io.BytesIO(gzip.compress(b'<title>Sign in to GitHub</title>'))
        response.headers = {'Content-Encoding': 'gzip'}
        self.assertEqual(archive.response_bytes(response, 1000), b'<title>Sign in to GitHub</title>')
        response = io.BytesIO(gzip.compress(b'x' * 1001))
        response.headers = {'Content-Encoding': 'gzip'}
        with self.assertRaisesRegex(archive.ArchiveError, 'too-large'):
            archive.response_bytes(response, 1000)

    def test_reviewed_large_replay_uses_reviewed_bound_and_verifies_full_sha256(self):
        size = 86_861_809
        chunk_size = 1024 * 1024
        chunk = b'x' * chunk_size
        git_digest = hashlib.sha1(f'blob {size}\0'.encode())
        reviewed_digest = hashlib.sha256()
        remaining = size
        while remaining:
            part = chunk if remaining >= chunk_size else chunk[:remaining]
            git_digest.update(part)
            reviewed_digest.update(part)
            remaining -= len(part)
        oid = git_digest.hexdigest()
        raw = 'https://raw.githubusercontent.com/owner/poc/' + 'a' * 40 + '/poc.zip'
        snap = {'url': archive.snapshot_url(raw, '20261213000000'), 'timestamp': '20261213000000'}
        identity = {'bytes': size, 'git_oid': oid, 'sha256': reviewed_digest.hexdigest(),
                    'cves': [CVE]}
        reads = []

        class StreamingResponse:
            headers = {}
            status = 200

            def __init__(self):
                self.remaining = size
                self.url = snap['url'].replace('/20261213000000/', '/20261213000000id_/')

            def read(self, size=-1):
                reads.append(size)
                count = min(size, self.remaining)
                self.remaining -= count
                return b'x' * count

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def replay():
            opener = MagicMock()
            opener.open.return_value = StreamingResponse()
            return opener

        with patch.object(archive, 'HASH_CHUNK_BYTES', chunk_size), \
                patch.object(archive, 'PENDING_INTERVAL', 0), \
                patch.object(archive, 'reviewed_replay_identity', return_value=identity), \
                patch.object(archive.request, 'build_opener', return_value=replay()):
            self.assertTrue(archive.verify_snapshot(snap, raw, [oid], strict_blobs=True))
        self.assertEqual(snap['blob'], oid)
        self.assertGreater(len(reads), 80)
        self.assertEqual(set(reads), {chunk_size})

        wrong = {**identity, 'sha256': '0' * 64}
        reads.clear()
        with patch.object(archive, 'HASH_CHUNK_BYTES', chunk_size), \
                patch.object(archive, 'PENDING_INTERVAL', 0), \
                patch.object(archive, 'reviewed_replay_identity', return_value=wrong), \
                patch.object(archive.request, 'build_opener', return_value=replay()):
            self.assertFalse(archive.verify_snapshot(snap, raw, [oid], strict_blobs=True))

    def test_corrupt_compressed_responses_are_target_errors(self):
        for body in (b'not-gzip', gzip.compress(b'poc')[:-8], b'\x1f\x8b\x08\x00' + b'\x00' * 6 + b'\x07'):
            with self.subTest(body=body):
                response = io.BytesIO(body)
                response.headers = {'Content-Encoding': 'gzip'}
                with self.assertRaisesRegex(archive.ArchiveError, 'invalid-compressed-response'):
                    archive.response_bytes(response, 1000)

    def test_corrupt_replay_is_replaced_instead_of_reusing_the_failed_capture(self):
        snap = snapshot()
        response = io.BytesIO(gzip.compress(b'poc')[:-8])
        response.headers = {'Content-Encoding': 'gzip'}
        response.status = 200
        response.url = snap['url'].replace(snap['timestamp'] + '/', snap['timestamp'] + 'id_/')
        opener = MagicMock()
        opener.open.return_value = response
        row = {**self.target, 'candidate': snap}
        with patch.object(archive.request, 'build_opener', return_value=opener):
            archive.verify_candidate(row)
        self.assertTrue(row['bad_capture'])
        self.assertNotIn('candidate', row)
        self.assertFalse(archive.valid_snapshot(row))


if __name__ == '__main__':
    unittest.main()
