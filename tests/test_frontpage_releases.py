from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import build_site
import releases


class FrontpageReleaseTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("archive_pocs.load_records", return_value={}))

    def test_description_formatting_is_text_and_encoded_payloads_are_preserved(self):
        self.assertEqual(build_site.normalise_block('<p>A &amp; B</p><p><strong>Example:</strong> '
                                                   '&lt;script&gt;alert(1)&lt;/script&gt;</p>'),
                         'A & B\nExample: <script>alert(1)</script>')
        literal = 'A filter can be bypassed with <a href="javascript:example">link</a>.'
        self.assertEqual(build_site.normalise_block(literal), literal)
        encoded = 'The bypass uses &#x6A;avascript: and the literal &lt;script&gt;.'
        self.assertEqual(build_site.normalise_block(encoded), encoded)

    def test_a_list_loses_its_marks_and_a_minus_stays(self):
        self.assertEqual(build_site.normalise_block('It returns\n -EINPROGRESS. Run\n    -E "x"\n- one\n - - two\n  ----   -----\n---\n---truncated---\n## Title\n'),
                         'It returns\n-EINPROGRESS. Run\n-E "x"\none\ntwo\n---truncated---\nTitle')

    def test_undated_cves_use_real_poc_observations_without_inventing_publication_dates(self):
        cve, url = 'CVE-2026-1234', 'https://github.com/owner/poc'
        other = 'https://github.com/owner/other'
        entry = {'cve': cve, 'poc': [url], 'collections': [other]}
        dated = {**entry, 'published': '2026-01-01'}
        unknown = {'cve': 'CVE-2026-1235', 'poc': [url]}
        ledger = {
            releases.key(cve, url): {'seen': '2026-10-21T00:30:00+02:00'},
            releases.key(cve, other): {'seen': '2026-10-21T10:00:00Z'},
            releases.key(unknown['cve'], url): {'imported': True}
        }
        build_site.add_observed_dates([entry, dated, unknown], ledger)
        self.assertEqual(entry['poc_observed'], '2026-10-20')
        self.assertNotIn('published', entry)
        self.assertNotIn('poc_observed', dated)
        self.assertNotIn('poc_observed', unknown)

    def test_trending_score_uses_the_same_current_stars_it_displays(self):
        cve = 'CVE-2026-1234'
        rows = [{'cve': cve, 'url': 'https://github.com/owner/' + name, 'released': '2026-10-21',
                 'stars': stars, 'score': score, 'kev': True}
                for name, stars, score in [('first', 100, 100), ('second', 1, 1)]]
        refreshed = build_site.enrich_trending(rows, {'owner/first': [0, '2026-10-21'],
                                                     'owner/second': [200, '2026-10-21']}, {}, {cve})
        self.assertEqual([row['stars'] for row in refreshed], [200, 0])
        self.assertTrue(refreshed[0]['url'].endswith('/second'))
        self.assertFalse(any(row['kev'] for row in refreshed))
        shared = {**refreshed[0], 'stars': 50000, 'shared_repository': True}
        self.assertEqual(build_site.trending_score(shared), 0)

    def test_landed_uses_release_order_and_keeps_zero_star_and_collection_artifacts(self):
        cve = 'CVE-2024-26642'
        repo = 'https://github.com/owner/new-poc'
        path = 'https://github.com/google/security-research/tree/master/pocs/linux/kernelctf/CVE-2024-26642_cos'
        older = 'https://github.com/owner/old-poc'
        unknown = 'https://github.com/owner/imported-poc'
        missing = 'https://github.com/owner/removed-poc'
        entries = [{'cve': cve, 'desc': 'nf_tables', 'poc': [repo, older, unknown], 'collections': [path]}]
        ledger = {}
        now = '2026-10-06T22:00:00Z'
        for url, date in ((repo, '2026-10-06T20:00:00Z'), (path, '2026-10-05T00:00:00Z'),
                          (older, '2024-01-01T00:00:00Z'), (missing, '2026-10-06T21:00:00Z')):
            releases.record(ledger, cve, url, {'commit': date, 'commit_verified': True},
                            observed_at=now, import_mode=True)
        releases.record(ledger, cve, unknown, observed_at=now, import_mode=True)
        rows = build_site.build_landed(entries, {'owner/new-poc': [0, '2026-10-06'],
                                               'owner/old-poc': [999, '2026-10-06'],
                                               'google/security-research': [5000, '2026-10-06']},
                                      {cve: []}, ledger, now=now)
        self.assertEqual([row['url'] for row in rows], [repo, path])
        self.assertEqual([row['stars'] for row in rows], [0, 5000])
        self.assertEqual([row['released'] for row in rows], ['2026-10-06T20:00:00Z', '2026-10-05T00:00:00Z'])
        self.assertTrue(all(row['page'] == '/' + cve and row['kev'] for row in rows))
        # A null in yesterday's trending feed must not shadow a fresh zero.
        rows = build_site.build_landed(entries, {'owner/new-poc': [0, '2026-10-06']}, {}, ledger,
                                      now=now, candidates=[{'cve': cve, 'url': repo, 'stars': None,
                                                            'desc': 'Repository summary'}])
        self.assertEqual(rows[0]['stars'], 0)
        self.assertEqual(rows[0]['desc'], 'Repository summary')

    def test_pinned_release_keeps_its_repository_name_in_just_landed(self):
        cve = 'CVE-2025-64714'
        url = 'https://github.com/owner/privatebin-poc/blob/' + 'a' * 40 + '/exploit.py'
        ledger = {}
        releases.record(ledger, cve, url, {'created': '2026-10-06T20:00:00Z'},
                        observed_at='2026-10-06T22:00:00Z')
        rows = build_site.build_landed([{'cve': cve, 'poc': [url]}], {}, {}, ledger,
                                      now='2026-10-06T22:00:00Z',
                                      candidates=[{'cve': cve, 'url': url, 'name': 'privatebin-poc'}])
        self.assertEqual(rows[0]['name'], 'privatebin-poc')

    def test_removed_rejected_or_copied_artifacts_cannot_leak_from_the_ledger(self):
        cve = 'CVE-2024-1234'
        urls = ['https://github.com/owner/' + name for name in ('kept', 'copy', 'gone', 'bulk')]
        ledger = {}
        for url in urls:
            releases.record(ledger, cve, url, {'created': '2026-10-06T01:00:00Z'},
                            observed_at='2026-10-06T22:00:00Z')
        ledger[releases.key(cve, urls[1])]['copy'] = releases.key(cve, urls[0])
        ledger[releases.key(cve, urls[2])]['gone'] = '2026-10-06T21:00:00Z'
        ledger[releases.key(cve, urls[3])]['bulk'] = True
        entries = [{'cve': cve, 'poc': urls}]
        rows = build_site.build_landed(entries, {}, {}, ledger, now='2026-10-06T22:00:00Z')
        self.assertEqual([row['url'] for row in rows], urls[:1])
        self.assertEqual(build_site.build_landed([], {}, {}, ledger, now='2026-10-06T22:00:00Z'), [])
