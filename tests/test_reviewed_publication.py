from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import build_site
import releases
import source_artifacts

SPEC = importlib.util.spec_from_file_location('reviewed_trending', ROOT / '.github/getTrending.py')
trending = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trending)


class ReviewedPublicationTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("archive_pocs.load_records", return_value={}))
        build_site.scoped_source_pairs.cache_clear()

    def tearDown(self):
        build_site.scoped_source_pairs.cache_clear()

    def test_scoped_root_exclusions_follow_the_inspected_revision(self):
        pairs = (
            ('CVE-2026-66066', 'rails/rails-forensics-cve-2026-66066'),
            ('CVE-2025-62215', 'uky007/cve-2025-62215_analysis'),
            ('CVE-2026-43805', 'wtcyj/cve-2026-43805-analysis'),
            ('CVE-2008-2992', 'jonas-holmberg/cve-2008-2992'),
            ('CVE-2026-65330', 'bytev0rtex/cve-2026-65330'),
            ('CVE-2026-33331', 'abhayclasher/cve-2026-33331'),
        )
        exclusions = {(row['cve'], row['repository'].lower()): row['revision']
                      for row in source_artifacts.exclusion_rows() if row.get('revision_scoped')}
        for cve, repository in pairs:
            with self.subTest(cve=cve):
                revision = exclusions[(cve, repository)]
                root = f'https://github.com/{repository}'
                with patch.object(build_site, 'source_candidate_rows',
                                  return_value={repository: {'cves': [cve], 'revision': revision}}):
                    self.assertEqual(build_site.dedupe_source_links([root], cve), [])
                with patch.object(build_site, 'source_candidate_rows',
                                  return_value={repository: {'cves': [cve], 'revision': 'f' * 40}}):
                    self.assertEqual(build_site.dedupe_source_links([root], cve), [root])

    def test_trending_omits_withdrawn_pair_until_revalidated(self):
        cve = 'CVE-2026-1234'
        withdrawn, valid = 'https://github.com/owner/withdrawn', 'https://github.com/owner/valid'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'releases').mkdir()
            trending = root / 'trending.json'
            trending.write_text(json.dumps([{'cve': cve, 'url': withdrawn},
                                            {'cve': cve, 'url': valid}]))
            (root / 'releases/2026.json').write_text(json.dumps({'entries': {
                releases.key(cve, withdrawn): {'gone': '2026-12-13T00:00:00Z',
                                                'gone_reason': 'withdrawn'}}}))
            with patch.object(build_site, 'INDEX', root), \
                    patch.object(build_site, 'TRENDING_INPUT', trending), \
                    patch.object(build_site.link_health, 'unavailable', return_value=False):
                self.assertEqual(build_site.build_trending(set()), [{'cve': cve, 'url': valid}])

    def test_reviewed_exclusion_applies_to_stale_links_and_trending_rows(self):
        cve, name = 'CVE-2026-109618', 'researcher/misattributed'
        url = f'https://github.com/{name}'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'trending.json'
            path.write_text(json.dumps([{'cve': cve, 'url': url}, {'cve': 'CVE-2024-1234', 'url': url}]))
            with patch.object(build_site, 'load_source_exclusions', return_value={(cve, name)}), \
                    patch.object(build_site, 'TRENDING_INPUT', path):
                self.assertEqual(build_site.dedupe_source_links([url, url + '/blob/main/poc.py'], cve), [])
                self.assertEqual([row['cve'] for row in build_site.build_trending([])], ['CVE-2024-1234'])

    def test_reviewed_pinned_artifact_wins_over_existing_repository_root(self):
        row = source_artifacts.load_reviews()[0]
        artifact = source_artifacts.ArtifactEvidence(row['cve'], row['repository'], row['path'],
                                                    row['revision'], row['sha256'], row['id'])
        root = f"https://github.com/{row['repository']}"
        for links in ([root, artifact.url], [artifact.url, root]):
            self.assertEqual(build_site.dedupe_source_links(links, row['cve']), [artifact.url])
        unrelated = root + '/blob/main/unreviewed.py'
        self.assertEqual(build_site.dedupe_source_links([root, unrelated], row['cve']), [root])

    def test_reviewed_pinned_tenable_pocs_survive_same_repository_collections(self):
        cves = ('CVE-2018-8840', 'CVE-2018-15705', 'CVE-2018-15707',
                'CVE-2019-3921', 'CVE-2020-12080')
        reviews = {row['cve']: row for row in source_artifacts.load_reviews() if row['cve'] in cves}
        self.assertEqual(set(reviews), set(cves))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for cve in cves:
                source = ROOT / 'cves' / cve[4:8] / f'{cve}.md'
                target = root / cve[4:8] / source.name
                target.parent.mkdir(exist_ok=True)
                content = source.read_text(encoding='utf-8')
                if cve == 'CVE-2018-8840':
                    content = content.replace('\n#### Collections\n',
                                              '\n- https://github.com/tenable/poc/blob/main/unreviewed.py\n\n#### Collections\n')
                target.write_text(content, encoding='utf-8')
            with patch.object(build_site, 'CVES', root), \
                    patch.object(build_site, 'load_metadata', return_value={}), \
                    patch.object(build_site, 'load_dates', return_value={}), \
                    patch.object(build_site, 'load_verified_references', return_value=set()), \
                    patch('archive_pocs.archived_fallbacks', return_value={}):
                entries, total = build_site.build_cve_list(set())
        self.assertEqual(total, len(cves))
        by_cve = {entry['cve']: entry for entry in entries}
        for cve in cves:
            with self.subTest(cve=cve):
                row = reviews[cve]
                pinned = source_artifacts.ArtifactEvidence(row['cve'], row['repository'], row['path'],
                                                           row['revision'], row['sha256'], row['id']).url
                self.assertEqual(by_cve[cve]['poc'], [pinned])
                self.assertEqual(by_cve[cve]['collections'],
                                 [pinned.replace(f"/blob/{row['revision']}/", '/blob/master/')])

    def test_companion_artifacts_never_win_poc_deduplication(self):
        cases = (
            ('CVE-2024-4577', 'TrangTuanAnh/php2shell', 'src/php2shell/core/exploit.py',
             ('src/php2shell/core/encoder.py', 'src/php2shell/core/transport.py')),
            ('CVE-2026-142748', 'SIA-IOTechnology/Kittysploit-framework',
             'modules/exploits/windows/http/cve_2026_142748_rce.py',
             ('lib/exploit/nemesiis_cve_2026_142748.py',)),
            ('CVE-2017-12419', 'kylekk76/oscp-lab-poc-patches',
             'CVE-2017-12419/README.md', ('CVE-2017-12419/rogue_mysql_read.py',)),
            ('CVE-2023-34152', 'kylekk76/oscp-lab-poc-patches',
             'CVE-2023-34152/README.md', ('CVE-2023-34152/generate_pipe_filename.py',)),
        )
        reviews = source_artifacts.load_reviews()
        for cve, repository, primary_path, companion_paths in cases:
            with self.subTest(cve=cve):
                paths = {primary_path, *companion_paths}
                rows = [dict(row, companion_only=row['path'] != primary_path)
                        for row in reviews if row['cve'] == cve and row['repository'] == repository
                        and row['path'] in paths]
                self.assertEqual({row['path'] for row in rows}, paths)
                artifacts = {row['path']: source_artifacts.ArtifactEvidence(
                    row['cve'], row['repository'], row['path'], row['revision'], row['sha256'], row['id']).url
                    for row in rows}
                primary = artifacts[primary_path]
                companions = [artifacts[path] for path in companion_paths]
                raw_companions = [f"https://raw.githubusercontent.com/{repository}/{row['revision']}/{row['path']}"
                                  for row in rows if row['path'] in companion_paths]
                root = f'https://github.com/{repository}'
                with patch.object(source_artifacts, 'load_reviews', return_value=rows), \
                        patch.object(build_site, 'load_source_exclusions', return_value=set()), \
                        patch.object(build_site, 'load_scoped_source_exclusions', return_value=set()):
                    build_site.reviewed_artifact_keys.cache_clear()
                    build_site.companion_artifact_paths.cache_clear()
                    try:
                        self.assertEqual(build_site.reviewed_artifact_keys()[cve],
                                         {build_site.link_key(primary)})
                        self.assertEqual(build_site.dedupe_source_links([root, *companions, primary], cve),
                                         [primary])
                        self.assertEqual(build_site.dedupe_source_links([*companions, *raw_companions], cve), [])
                        self.assertEqual(build_site.dedupe_source_links([*companions, *raw_companions], cve,
                                                                         preserve_paths=True), [])
                    finally:
                        build_site.reviewed_artifact_keys.cache_clear()
                        build_site.companion_artifact_paths.cache_clear()

    def test_scoped_rejection_filters_pinned_source_after_repository_moves(self):
        cve, name, revision = 'CVE-2024-1234', 'researcher/CVE-2024-1234', 'a' * 40
        root = f'https://github.com/{name}'
        pinned = f'{root}/blob/{revision}/exploit.py'
        raw = f'https://raw.githubusercontent.com/{name}/{revision}/exploit.py'
        other = 'CVE-2024-5678'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'trending.json'
            path.write_text(json.dumps([{'cve': cve, 'url': url} for url in (root, pinned, raw)]
                                       + [{'cve': other, 'url': pinned}]))
            with patch.object(build_site, 'load_scoped_source_exclusions',
                              return_value={(cve, name.lower(), revision)}), \
                    patch.object(source_artifacts, 'exclusion_rows',
                                 return_value=[{'cve': cve, 'repository': name, 'revision': revision,
                                                'revision_scoped': True}]), \
                    patch.object(build_site, 'source_candidate_rows', return_value={}), \
                    patch.object(build_site, 'TRENDING_INPUT', path):
                self.assertEqual(build_site.dedupe_source_links([root, pinned], cve), [root])
                self.assertEqual(build_site.dedupe_source_links([raw], cve, preserve_paths=True), [])
                self.assertEqual([(row['cve'], row['url']) for row in build_site.build_trending([])],
                                 [(cve, root), (other, pinned)])

    def test_multiple_reviewed_primary_paths_survive_repository_deduplication(self):
        cve, name = 'CVE-2024-1234', 'researcher/CVE-2024-1234-lab'
        evidence = [source_artifacts.ArtifactEvidence(cve, name, path, 'a' * 40, 'b' * 64, 'test')
                    for path in ['expl/longer.py', 'expl/a.py']]
        row = {'name': name.split('/')[1], 'full_name': name, 'html_url': f'https://github.com/{name}'}
        content = {'root': {'entries': [{'name': 'expl', 'type': 'tree'}]},
                   'readmeMd': {'text': f'PoC for {cve}'}, 'defaultBranchRef': {'target': {'oid': 'a' * 40}}}
        def attach(repo, *args, **kwargs):
            repo['_source_artifacts'] = tuple(evidence)
        with patch.object(trending, 'graphql', return_value={'r0': content}), \
                patch.object(trending, 'load_blacklist', return_value=[]), \
                patch.object(trending, 'attach_source_artifacts', side_effect=attach), \
                patch.object(build_site, 'reviewed_artifact_keys', return_value={cve: {build_site.link_key(a.url) for a in evidence}}):
            accepted, paths = trending.qualifying_repositories([row], '')
            published = build_site.dedupe_source_links(
                [row['html_url'], evidence[0].url, row['html_url'] + '/blob/main/unreviewed.py',
                 evidence[1].url, evidence[0].url], cve)
            newer = releases.utcnow()
            older = (releases.timestamp(newer) - timedelta(minutes=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
            ledger = releases.Ledger()
            candidates = []
            for artifact, released in zip(evidence, (newer, older)):
                ledger[releases.key(cve, artifact.url)] = {
                    'cve': cve, 'url': artifact.url, 'released': released, 'basis': 'commit',
                }
                candidates.append({**accepted[0], '_artifact_url': artifact.url, '_released': released})
            with tempfile.TemporaryDirectory() as temp:
                metadata = Path(temp) / 'metadata.json'
                metadata.write_text('{}')
                with patch.object(build_site, 'REPO_META', metadata), \
                        patch.object(build_site, 'build_cve_list',
                                     return_value=([{'cve': cve, 'poc': [a.url for a in evidence]}], 1)), \
                        patch.object(trending, 'known_exploited', return_value=set()):
                    merged = trending.ledger_landed(ledger, candidates)
        self.assertEqual(len(accepted), 1)
        self.assertIn(accepted[0]['_artifact_url'], published)
        self.assertEqual(published, [evidence[0].url, evidence[1].url])
        self.assertEqual(set(paths[name]), {a.path for a in evidence})
        self.assertEqual([item.get('_artifact_url') or item['html_url'] for item in merged],
                         [evidence[0].url, evidence[1].url])

    def test_landed_merge_rejects_a_link_that_publication_dedupes_away(self):
        cve = 'CVE-2024-1234'
        root = f'https://github.com/unknown/{cve}'
        payload = root + '/blob/main/exploit.py'
        candidate = {'cve': cve, 'html_url': root, '_artifact_url': payload, '_released': '2026-10-07T00:00:00Z'}
        with tempfile.TemporaryDirectory() as temp:
            metadata = Path(temp) / 'metadata.json'
            metadata.write_text('{}')
            with patch.object(build_site, 'REPO_META', metadata), \
                    patch.object(build_site, 'build_cve_list', return_value=([{'cve': cve, 'poc': [root]}], 1)), \
                    patch.object(trending, 'known_exploited', return_value=set()):
                self.assertEqual(trending.ledger_landed({}, [candidate]), [])

    def test_landed_merge_keeps_reviewed_payload_that_will_replace_root(self):
        row = source_artifacts.load_reviews()[0]
        artifact = source_artifacts.ArtifactEvidence(row['cve'], row['repository'], row['path'],
                                                    row['revision'], row['sha256'], row['id'])
        root = f"https://github.com/{row['repository']}"
        candidate = {'cve': row['cve'], 'html_url': root, '_artifact_url': artifact.url,
                     '_released': '2026-10-07T00:00:00Z'}
        with tempfile.TemporaryDirectory() as temp:
            metadata = Path(temp) / 'metadata.json'
            metadata.write_text('{}')
            with patch.object(build_site, 'REPO_META', metadata), \
                    patch.object(build_site, 'build_cve_list', return_value=([{'cve': row['cve'], 'poc': [root]}], 1)), \
                    patch.object(trending, 'known_exploited', return_value=set()):
                self.assertEqual(trending.ledger_landed({}, [candidate]), [candidate])

    def test_landed_switch_replaces_dated_root_without_removing_other_sources_or_cves(self):
        row = source_artifacts.load_reviews()[0]
        artifact = source_artifacts.ArtifactEvidence(row['cve'], row['repository'], row['path'],
                                                    row['revision'], row['sha256'], row['id'])
        root = f"https://github.com/{row['repository']}"
        other_cve = 'CVE-2024-1234'
        other_source = 'https://github.com/another/poc'
        released = trending.releases.utcnow()
        ledger = trending.releases.Ledger()
        entries = [{'cve': row['cve'], 'poc': [root, other_source]}, {'cve': other_cve, 'poc': [root]}]
        for entry in entries:
            for url in entry['poc']:
                trending.releases.record(ledger, entry['cve'], url,
                                         {'commit': released, 'commit_verified': True,
                                          'history_version': trending.releases.HISTORY_VERSION})
        candidate = {'cve': row['cve'], 'html_url': root, '_artifact_url': artifact.url, '_released': released}
        with tempfile.TemporaryDirectory() as temp:
            metadata = Path(temp) / 'metadata.json'
            metadata.write_text('{}')
            with patch.object(build_site, 'REPO_META', metadata), \
                    patch.object(build_site, 'build_cve_list', return_value=(entries, len(entries))), \
                    patch.object(trending, 'known_exploited', return_value=set()):
                merged = trending.ledger_landed(ledger, [candidate])
        actual = {(trending.cve_of(item), item.get('_artifact_url') or item['html_url']) for item in merged}
        self.assertEqual(actual, {(row['cve'], artifact.url), (row['cve'], other_source), (other_cve, root)})
        self.assertIn(candidate, merged)

    def test_landed_merge_preserves_dated_curated_sibling_variants(self):
        cve = 'CVE-2024-1234'
        urls = [f'https://github.com/google/security-research/blob/master/pocs/{cve}/variant-{n}.c'
                for n in range(3)]
        released = trending.releases.utcnow()
        ledger = trending.releases.Ledger()
        for url in urls:
            trending.releases.record(ledger, cve, url, {'commit': released, 'commit_verified': True,
                                                       'history_version': trending.releases.HISTORY_VERSION})
        candidate = {'cve': cve, 'html_url': 'https://github.com/google/security-research',
                     '_artifact_url': urls[0], '_released': released}
        entries = [{'cve': cve, 'poc': [], 'collections': urls}]
        with tempfile.TemporaryDirectory() as temp:
            metadata = Path(temp) / 'metadata.json'
            metadata.write_text('{}')
            with patch.object(build_site, 'REPO_META', metadata), \
                    patch.object(build_site, 'build_cve_list', return_value=(entries, 1)), \
                    patch.object(trending, 'known_exploited', return_value=set()):
                merged = trending.ledger_landed(ledger, [candidate])
        self.assertEqual({item.get('_artifact_url') or item['html_url'] for item in merged}, set(urls))
        self.assertIn(candidate, merged)

    def test_curated_variants_keep_independent_paths(self):
        urls = [f'https://github.com/google/security-research/blob/master/pocs/CVE-2024-1234/variant-{n}.c'
                for n in range(116)]
        self.assertEqual(build_site.dedupe_source_links(urls, 'CVE-2024-1234', preserve_paths=True), urls)


if __name__ == '__main__':
    unittest.main()
