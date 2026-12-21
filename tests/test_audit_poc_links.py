from __future__ import annotations

import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import audit_poc_links
import link_health
from update_cves import GitHubClient


class RepositorySurveyTests(unittest.TestCase):
    def test_inventory_excludes_advisories_and_canonicalizes_all_source_repositories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '2026').mkdir()
            (root / '2026/CVE-2026-1234.md').write_text(
                '#### Github\n- https://github.com/Owner/Repo.git\n'
                '#### Reference\n- https://github.com/advisories/GHSA-abcd\n'
                '- https://github.com/vendor/project/security/advisories/GHSA-abcd\n'
                '#### Collections\n- https://github.com/Other/Collection/blob/main/file.py\n')
            with patch.object(audit_poc_links, 'CVES', root):
                prunable, referenced = audit_poc_links.collect_repositories()
            self.assertEqual(set(prunable), {'owner/repo'})
            self.assertEqual(referenced, {'owner/repo', 'other/collection'})

    def repo(self, filename: str = "README.md") -> dict:
        return {
            "nameWithOwner": "owner/poc",
            "isPrivate": False,
            "visibility": "PUBLIC", "isDisabled": False,
            "stargazerCount": 10,
            "pushedAt": "2026-10-06T12:00:00Z",
            "root": {"entries": [{"name": filename, "type": "blob"}]},
            "readmeMd": None,
        }

    def survey(self, payload: dict, names: list[str] | None = None) -> tuple:
        with patch.object(audit_poc_links, "http_json", return_value=payload), \
                patch.object(link_health, "check_url", return_value=False):
            missing, metadata, _ = audit_poc_links.survey(GitHubClient("test-token"), names or ["owner/poc"])
            return missing, metadata

    def test_preserves_repository_when_readme_lookup_fails(self) -> None:
        self.assertEqual(self.survey({
            "data": {"r0": self.repo()},
            "errors": [{"type": "INTERNAL", "path": ["r0", "readmeMd"]}],
        }), (set(), {}))

    def test_nested_not_found_does_not_mean_repository_is_deleted(self) -> None:
        self.assertEqual(self.survey({
            "data": {"r0": self.repo("exploit.py")},
            "errors": [{"type": "NOT_FOUND", "path": ["r0", "readmeMd"]}],
        }), (set(), {}))

    def test_pathless_error_preserves_the_batch(self) -> None:
        self.assertEqual(self.survey({
            "data": {"r0": self.repo()},
            "errors": [{"type": "INTERNAL", "message": "Temporary failure"}],
        }), (set(), {}))

    def test_confirmed_missing_repository_is_removed(self) -> None:
        self.assertEqual(self.survey({
            "data": {"r0": None},
            "errors": [{"type": "NOT_FOUND", "path": ["r0"]}],
        }), ({"owner/poc"}, {}))

    def test_complete_bare_repository_is_removed(self) -> None:
        self.assertEqual(self.survey({"data": {"r0": self.repo()}}), ({"owner/poc"}, {}))

    def test_lowercase_readme_is_requested_and_keeps_public_repository(self) -> None:
        for filename, field in (("readme.md", "readmeLower"), ("Readme.md", "readmeTitle")):
            with self.subTest(filename=filename):
                repo = self.repo(filename)
                repo[field] = {"text": "# CVE PoC\n" + "Reproduction steps and payload details.\n" * 40}

                def response(_url, *, data, **_kwargs):
                    self.assertIn(f'{field}: object(expression: "HEAD:{filename}")', data["query"])
                    return {"data": {"r0": repo}}

                with patch.object(audit_poc_links, "http_json", side_effect=response):
                    self.assertEqual(
                        audit_poc_links.survey(GitHubClient("test-token"), ["owner/poc"]),
                        (set(), {"owner/poc": [10, "2026-10-06"]}, set()),
                    )

    def test_partial_failure_keeps_other_repository_metadata(self) -> None:
        self.assertEqual(self.survey({
            "data": {"r0": self.repo(), "r1": self.repo("exploit.py")},
            "errors": [{"type": "INTERNAL", "path": ["r0", "readmeMd"]}],
        }, ["owner/poc", "owner/healthy"]), (set(), {"owner/healthy": [10, "2026-10-06"]}))

    def test_public_confirmation_caps_and_defers_unchecked_aliases(self) -> None:
        names = [f'owner/{index:03d}' for index in range(audit_poc_links.PUBLIC_CONFIRM_LIMIT + 5)]

        def response(_url, *, data, **_kwargs):
            query = data['query']
            self.assertIn('isDisabled', query)
            count = query.count('repository(owner:')
            return {'data': {}, 'errors': [{'type': 'FORBIDDEN', 'path': [f'r{index}']}
                                           for index in range(count)]}

        for deadline, expected in ((time.time() + 10000, audit_poc_links.PUBLIC_CONFIRM_LIMIT),
                                   (time.time() - 1, 0), (0, 0)):
            with self.subTest(expected=expected), \
                    patch.object(audit_poc_links, 'http_json', side_effect=response), \
                    patch.object(link_health, 'survey_urls', side_effect=lambda urls, **_: (set(urls), set())) as public:
                missing, metadata, unavailable = audit_poc_links.survey(
                    GitHubClient('test-token'), names, confirmation_deadline=deadline)
            self.assertEqual(len(missing), expected)
            self.assertEqual(unavailable, missing)
            self.assertEqual(metadata, {})
            self.assertEqual(sum(len(call.args[0]) for call in public.call_args_list), expected)

    def test_public_confirmation_rotates_after_inconclusive_names(self) -> None:
        names = ['owner/a', 'owner/b', 'owner/c']
        state = {}
        checked = []

        def response(_url, *, data, **_kwargs):
            count = data['query'].count('repository(owner:')
            return {'data': {}, 'errors': [{'type': 'FORBIDDEN', 'path': [f'r{index}']}
                                           for index in range(count)]}

        with patch.object(audit_poc_links, 'PUBLIC_CONFIRM_LIMIT', 2), \
                patch.object(audit_poc_links, 'http_json', side_effect=response), \
                patch.object(link_health, 'check_url', side_effect=lambda url, _: checked.append(url) or True):
            self.assertEqual(audit_poc_links.survey(
                GitHubClient('test-token'), names, confirmation_deadline=time.time() + 10000,
                confirmation_state=state), (set(), {}, set()))
            self.assertEqual(set(checked), {'https://github.com/owner/a', 'https://github.com/owner/b'})
            self.assertEqual(state['confirmation_cursor'], 'owner/b')
            checked.clear()
            self.assertEqual(audit_poc_links.survey(
                GitHubClient('test-token'), names, confirmation_deadline=time.time() + 10000,
                confirmation_state=state), (set(), {}, set()))
        self.assertEqual(set(checked), {'https://github.com/owner/c', 'https://github.com/owner/a'})
        self.assertEqual(state['confirmation_cursor'], 'owner/a')


class ReferenceAuditTests(unittest.TestCase):
    def test_checks_get_instead_of_trusting_head_routes(self) -> None:
        url = "https://example.com/poc"
        response = MagicMock()
        response.__enter__.return_value.status = 206
        with patch.object(link_health.request, "urlopen", return_value=response) as fetch:
            self.assertEqual(audit_poc_links.dead_references([url], workers=1, timeout=1), set())
            self.assertEqual(fetch.call_args.args[0].get_method(), "GET")
            self.assertNotIn("Authorization", fetch.call_args.args[0].headers)
            response.__enter__.return_value.read.assert_called_once_with(1)

    def test_get_confirms_reference_is_missing(self) -> None:
        url = "https://example.com/poc"
        for code in (404, 410):
            with self.subTest(code=code), patch.object(
                link_health.request,
                "urlopen",
                side_effect=HTTPError(url, code, "Missing", {}, None),
            ) as fetch:
                self.assertEqual(audit_poc_links.dead_references([url], workers=1, timeout=1), {url})
                self.assertEqual([call.args[0].get_method() for call in fetch.call_args_list], ["GET"])


class RecoveredLinkTests(unittest.TestCase):
    def test_corrected_scoped_repository_root_is_restored_at_its_current_revision(self) -> None:
        cve, name = "CVE-2026-1234", "owner/poc"
        url, rejected, current = f"https://github.com/{name}", "a" * 40, "b" * 40
        ledger = {"row": {"cve": cve, "url": url, "repo": 12, "field": "poc",
                          "section": "#### Github", "gone": "2026-10-01T00:00:00Z",
                          "gone_reason": "unavailable"}}
        repo = {"databaseId": 12, "createdAt": "2020-01-01T00:00:00Z",
                "isPrivate": False, "visibility": "PUBLIC", "isDisabled": False,
                "defaultBranchRef": {"target": {"oid": current}}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cves = root / "cves"
            path = cves / "2026" / f"{cve}.md"
            path.parent.mkdir(parents=True)
            path.write_text("### POC\n\n#### Github\nNo PoCs found on GitHub currently.\n")
            inventory = root / "github.txt"
            rule = {"cve": cve, "repository": name, "revision": rejected,
                    "revision_scoped": True, "reason": "Old revision has no exploit."}
            with patch.object(audit_poc_links, "CVES", cves), \
                    patch.object(audit_poc_links, "GITHUB_LIST", inventory), \
                    patch.object(audit_poc_links, "load_blacklist", return_value=[]), \
                    patch.object(link_health, "unavailable", return_value=False), \
                    patch("source_artifacts.exclusion_rows", return_value=[rule]), \
                    patch("build_site.load_metadata", return_value={}), \
                    patch("build_site.load_reference_exclusions", return_value=set()), \
                    patch("build_site.load_source_exclusions", return_value=set()), \
                    patch("build_site.load_managed_references", return_value=set()), \
                    patch("build_site.load_verified_references", return_value=set()), \
                    patch("update_cves.load_record_state", return_value={}), \
                    patch("update_cves.qualifying_repo_cves", return_value={cve}):
                self.assertEqual(audit_poc_links.restore_recovered(
                    ledger, {name: repo}, set()), 1)
            pinned = f"{url}/tree/{current}"
            self.assertEqual(audit_poc_links.section_links(path.read_text(), "#### Github"), [pinned])
            self.assertEqual(inventory.read_text(), f"{cve} - {pinned}\n")


class KevRefreshTests(unittest.TestCase):
    def row(self, cve: str = "CVE-2026-12345") -> dict:
        return {"cveID": cve, "dateAdded": "2026-10-06", "knownRansomwareCampaignUse": "Known"}

    def test_incomplete_or_invalid_catalogue_preserves_stored_flags(self) -> None:
        row = self.row()
        invalid = [
            {"count": 0, "vulnerabilities": []},
            {"count": 2, "vulnerabilities": [row]},
            {"count": 2, "vulnerabilities": [row, row]},
            {"count": 1, "vulnerabilities": [self.row("NOT-A-CVE")]},
            {"count": 1, "vulnerabilities": [{"cveID": "CVE-2026-12345"}]},
            {"vulnerabilities": [row]},
            {"count": True, "vulnerabilities": [row]},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "kev.json"
            old = '{"CVE-2026-10000":["2026-01-01",0]}\n'
            for payload in invalid:
                path.write_text(old, encoding="utf-8")
                with self.subTest(payload=payload), patch.object(audit_poc_links, "KEV_FILE", path), patch.object(
                    audit_poc_links, "http_json", return_value=payload
                ):
                    self.assertIsNone(audit_poc_links.refresh_kev(dry_run=False))
                    self.assertEqual(path.read_bytes(), old.encode("utf-8"))

    def test_kev_only_reports_an_outage_as_failure_and_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "kev.json"
            old = '{"CVE-2026-10000":["2026-01-01",0]}\n'
            path.write_text(old)
            with patch.object(audit_poc_links, "KEV_FILE", path), \
                    patch.object(sys, "argv", ["audit_poc_links.py", "--kev-only"]), \
                    patch.object(sys, "stdout", new_callable=io.StringIO) as output, \
                    patch.object(sys, "stderr", new_callable=io.StringIO) as errors, \
                    patch.object(audit_poc_links, "http_json", side_effect=[
                        TimeoutError("CISA unavailable"), {"count": 1, "vulnerabilities": [self.row()]}
                    ]):
                self.assertEqual(audit_poc_links.main(), 1)
                self.assertNotIn("known-exploited", output.getvalue())
                self.assertIn("CISA KEV refresh failed", errors.getvalue())
                self.assertEqual(path.read_text(), old)
                self.assertEqual(audit_poc_links.main(), 0)
                self.assertIn("1 known-exploited", output.getvalue())
                self.assertEqual(json.loads(path.read_text()), {"CVE-2026-12345": ["2026-10-06", 1]})

    def test_complete_nonempty_catalogue_can_add_and_remove_entries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "kev.json"
            path.write_text(json.dumps({
                "CVE-2026-10000": ["2026-01-01", 0], "CVE-2026-12345": ["2026-01-02", 0],
            }), encoding="utf-8")
            rows = [self.row(), self.row("CVE-2026-12346")]
            with patch.object(audit_poc_links, "KEV_FILE", path), patch.object(
                audit_poc_links, "http_json", return_value={"count": len(rows), "vulnerabilities": rows}
            ):
                self.assertEqual(audit_poc_links.refresh_kev(dry_run=False), len(rows))
                self.assertEqual(json.loads(path.read_text()), {
                    "CVE-2026-12345": ["2026-10-06", 1], "CVE-2026-12346": ["2026-10-06", 1],
                })

    def test_failed_atomic_replace_preserves_catalogue(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "kev.json"
            old = '{"CVE-2026-10000":["2026-01-01",0]}\n'
            path.write_text(old, encoding="utf-8")
            with patch.object(audit_poc_links, "KEV_FILE", path), patch.object(
                audit_poc_links, "http_json", return_value={"count": 1, "vulnerabilities": [self.row()]}
            ), patch.object(Path, "replace", side_effect=OSError("Replace unavailable")):
                with self.assertRaisesRegex(OSError, "Replace unavailable"):
                    audit_poc_links.refresh_kev(dry_run=False)
            self.assertEqual(path.read_text(), old)
            self.assertEqual(list(Path(directory).iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
