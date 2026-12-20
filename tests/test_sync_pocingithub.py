from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import sync_pocingithub
import update_cves


class GitHubResponseTests(unittest.TestCase):
    def readers(self):
        return (
            ("repo0", update_cves, lambda: update_cves.GitHubClient("test").fetch_readmes(["owner/repo"])),
            ("r0", sync_pocingithub,
             lambda: sync_pocingithub.describe(update_cves.GitHubClient("test"), ["owner/repo"])),
        )

    def test_operational_graphql_errors_are_not_missing_repositories(self) -> None:
        for alias, module, read in self.readers():
            for error in (
                {"type": "RATE_LIMITED", "message": "Rate limited"},
                {"type": "INTERNAL", "message": "Internal error", "path": [alias]},
                {"type": "NOT_FOUND", "message": "Nested lookup failed", "path": [alias, "root"]},
            ):
                with self.subTest(reader=alias, error=error["message"]):
                    payload = {"data": {alias: None, "rateLimit": {"remaining": 100}}, "errors": [error]}
                    with patch.object(module, "http_json", return_value=payload) as fetch:
                        if alias == "repo0" and error.get("path") == [alias, "root"]:
                            result = read()
                            self.assertIn("Nested lookup failed", result[4]["owner/repo"])
                        else:
                            with self.assertRaises(RuntimeError):
                                read()
                        fetch.assert_called_once()

    def test_missing_repository_is_tolerated(self) -> None:
        for alias, module, read in self.readers():
            with self.subTest(reader=alias):
                payload = {
                    "data": {alias: None, "rateLimit": {"remaining": 100}},
                    "errors": [{"type": "NOT_FOUND", "path": [alias], "message": "Repository missing"}],
                }
                with patch.object(module, "http_json", return_value=payload):
                    result = read()
                self.assertFalse(result[0] if isinstance(result, tuple) else result)

    def test_incomplete_response_is_not_a_missing_repository(self) -> None:
        for alias, module, read in self.readers():
            with self.subTest(reader=alias), patch.object(
                module, "http_json", return_value={"data": {"rateLimit": {"remaining": 100}}}
            ):
                with self.assertRaises(RuntimeError):
                    read()

    def test_deleted_repository_does_not_discard_other_batch_results(self) -> None:
        names = ["owner/deleted", "owner/repo"]
        for prefix, module, read in (
            ("repo", update_cves, lambda: update_cves.GitHubClient("test").fetch_readmes(names)),
            ("r", sync_pocingithub,
             lambda: sync_pocingithub.describe(update_cves.GitHubClient("test"), names)),
        ):
            sibling = {"defaultBranchRef": {"target": {"oid": "a" * 40}},
                       "root": {"entries": [{"name": "README.md", "type": "blob"}]},
                       **{field: None for field in update_cves.README_PATHS},
                       "readmeMd": {"__typename": "Blob", "text": "PoC",
                                    "isBinary": False, "isTruncated": False}}
            payload = {
                "data": {f"{prefix}0": None, f"{prefix}1": sibling,
                         "rateLimit": {"remaining": 100}},
                "errors": [{"type": "NOT_FOUND", "path": [f"{prefix}0"]}],
            }
            with self.subTest(reader=prefix), patch.object(module, "http_json", return_value=payload) as fetch:
                result = read()
                self.assertEqual(set(result[0] if isinstance(result, tuple) else result), {"owner/repo"})
                if prefix == "repo":
                    self.assertEqual(result[4], {})
                    self.assertEqual(result[1]["owner/repo"], "PoC")
                    self.assertEqual(result[2]["owner/repo"], sibling["root"]["entries"])
                    self.assertEqual(result[3]["owner/repo"], "a" * 40)
                else:
                    self.assertEqual(result["owner/repo"]["readmeMd"]["text"], "PoC")
                fetch.assert_called_once()

    def test_near_exhausted_quota_aborts(self) -> None:
        for alias, module, read in self.readers():
            with self.subTest(reader=alias), patch.object(
                module, "http_json", return_value={"data": {alias: {}, "rateLimit": {"remaining": 0}}}
            ):
                with self.assertRaises(RuntimeError):
                    read()

    def test_rate_limit_stops_queued_batches_before_another_request(self):
        for reader in ('discovery', 'collection'):
            client = update_cves.GitHubClient('test')
            module = update_cves if reader == 'discovery' else sync_pocingithub
            read = client.fetch_readmes if reader == 'discovery' else lambda names: sync_pocingithub.describe(client, names)
            payload = {'errors': [{'type': 'RATE_LIMITED', 'message': 'Quota exhausted'}]}
            with self.subTest(reader=reader), patch.object(module, 'http_json', return_value=payload) as fetch:
                for name in ('owner/first', 'owner/queued'):
                    with self.assertRaises(update_cves.GitHubRateLimitError):
                        read([name])
                fetch.assert_called_once()

    def test_both_importers_read_case_and_extension_variants_in_one_request(self):
        for alias, module, read in self.readers():
            for field, path in update_cves.README_PATHS.items():
                candidate = {'nameWithOwner': 'owner/repo',
                             **{name: None for name in update_cves.README_PATHS},
                             field: {'__typename': 'Blob', 'text': 'Reproducer for CVE-2026-1234',
                                     'isBinary': False, 'isTruncated': False},
                             'defaultBranchRef': {'target': {'oid': 'a' * 40}},
                             'root': {'entries': [{'name': path, 'type': 'blob'}, {'name': 'exploit.py', 'type': 'blob'}]}}
                payload = {'data': {alias: candidate, 'rateLimit': {'remaining': 100}}}
                with self.subTest(reader=alias, path=path), patch.object(module, 'http_json', return_value=payload) as fetch:
                    result = read()
                    fetch.assert_called_once()
                    self.assertIn(
                        f'{field}: object(expression: "HEAD:{path}") '
                        '{ __typename ... on Blob { text isBinary isTruncated } }',
                        fetch.call_args.kwargs['data']['query'])
                    text = result[1]['owner/repo'] if isinstance(result, tuple) else update_cves.readme_text(result['owner/repo'])
                    self.assertIn('CVE-2026-1234', text)
                self.assertEqual(update_cves.qualifying_repo_cves(candidate, 2026, []), {'CVE-2026-1234'})

    def test_collection_importer_rejects_truncated_readme_before_classification(self):
        candidate = {"nameWithOwner": "owner/repo", "url": "https://github.com/owner/repo",
                     "defaultBranchRef": {"target": {"oid": "a" * 40}},
                     "root": {"entries": [{"name": "README.md", "type": "blob"},
                                          {"name": "exploit.py", "type": "blob"}]},
                     **{field: None for field in update_cves.README_PATHS},
                     "readmeMd": {"__typename": "Blob", "text": "PoC for CVE-2026-1234",
                                  "isBinary": False, "isTruncated": True}}
        self.assertEqual(update_cves.qualifying_repo_cves(candidate, 2026, []), {"CVE-2026-1234"})
        payload = {"data": {"r0": candidate, "rateLimit": {"remaining": 100}}}
        with patch.object(sync_pocingithub, "http_json", return_value=payload):
            with self.assertRaisesRegex(RuntimeError, "README content is incomplete"):
                sync_pocingithub.describe(update_cves.GitHubClient("test"), ["owner/repo"])

    def test_readme_case_does_not_promote_general_tools_or_placeholders(self):
        for field, path in update_cves.README_PATHS.items():
            for text, entries in (
                ('# Tool usage\n```sh\npython parser.py CVE-2026-1234\n```', ['parser.py', path]),
                ('PoC for CVE-2026-1234 coming soon', [path]),
            ):
                candidate = {'nameWithOwner': 'owner/tool', field: {'text': text},
                             'root': {'entries': [{'name': name, 'type': 'blob'} for name in entries]}}
                self.assertEqual(update_cves.qualifying_repo_cves(candidate, 2026, []), set())

    def test_batch_transport_failure_reports_incomplete_refresh(self) -> None:
        with patch.object(sys, "argv", ["sync_pocingithub.py"]), patch.dict(
            os.environ, {"GITHUB_TOKEN": "test"}
        ), patch.object(
            sync_pocingithub, "candidates",
            return_value={"CVE-2026-1234": {"https://github.com/owner/repo"}},
        ), patch.object(sync_pocingithub, "already_linked", return_value={}), patch.object(
            sync_pocingithub, "describe", side_effect=RuntimeError("API unavailable")
        ), patch.object(sync_pocingithub, "ensure_cve_entries", return_value=(set(), set())) as ensure, patch.object(
            sync_pocingithub, "append_inventory", return_value=0
        ) as reconcile:
            self.assertEqual(sync_pocingithub.main(), 1)
            self.assertEqual(ensure.call_args.args[0], {})
            self.assertEqual(reconcile.call_args.args[1], {})

    def test_failed_batch_keeps_successful_sibling_publication(self) -> None:
        cve = "CVE-2026-1234"
        name = "healthy/widget-poc"
        url = f"https://github.com/{name}"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / f"{cve}.md"
            path.write_text("#### Github\nNo PoCs found on GitHub currently.\n")
            def describe(client, names):
                if names == ["failed/widget-poc"]:
                    raise TimeoutError("API unavailable")
                return {name: {"nameWithOwner": name, "url": url, "description": f"PoC for {cve}",
                               "root": {"entries": [{"name": "poc.py"}]},
                               "readmeMd": {"text": f"Reproducer for {cve}"}}}
            with patch.object(sys, "argv", ["sync"]), patch.dict(os.environ, {"GITHUB_TOKEN": "test"}), \
                    patch.object(sync_pocingithub, "BATCH", 1), \
                    patch.object(sync_pocingithub, "candidates", return_value={cve: {url, "https://github.com/failed/widget-poc"}}), \
                    patch.object(sync_pocingithub, "already_linked", return_value={cve: (path, set())}), \
                    patch.object(sync_pocingithub, "describe", side_effect=describe), \
                    patch.object(sync_pocingithub, "ensure_cve_entries", return_value=(set(), set())), \
                    patch.object(sync_pocingithub, "append_inventory", return_value=1):
                self.assertEqual(sync_pocingithub.main(), 1)
            self.assertIn(url, path.read_text())

    def test_existing_markdown_link_is_not_restored_to_inventory(self) -> None:
        cve = "CVE-2026-1234"
        checker = "https://github.com/owner/version-check"
        exploit = "https://github.com/researcher/reproducer"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / f"{cve}.md"
            inventory = Path(directory) / "github.txt"
            path.write_text(f"#### Github\n- {checker}\n")
            repo = {"nameWithOwner": "researcher/reproducer", "url": exploit}
            with patch.object(sys, "argv", ["sync"]), patch.dict(os.environ, {"GITHUB_TOKEN": "test"}), \
                    patch.object(sync_pocingithub, "GITHUB_LIST", inventory), \
                    patch.object(sync_pocingithub, "candidates", return_value={cve: {checker, exploit}}), \
                    patch.object(sync_pocingithub, "already_linked", return_value={cve: (path, {checker})}), \
                    patch.object(sync_pocingithub, "describe", return_value={"researcher/reproducer": repo}), \
                    patch.object(sync_pocingithub, "qualifying_repo_cves", return_value={cve}), \
                    patch.object(sync_pocingithub, "attach_source_artifacts"), \
                    patch.object(sync_pocingithub, "ensure_cve_entries", return_value=(set(), set())), \
                    patch("link_health.unavailable", return_value=False):
                self.assertEqual(sync_pocingithub.main(), 0)
            self.assertEqual(inventory.read_text(), f"{cve} - {exploit}\n")
            self.assertIn(checker, path.read_text())

    def test_scoped_exclusion_blocks_only_the_inspected_revision(self) -> None:
        cve = "CVE-2026-1234"
        name = "owner/reproducer"
        url = f"https://github.com/{name}"
        rejected = "a" * 40
        newer = "b" * 40
        for revision, expected in ((rejected, False), (newer, True)):
            with self.subTest(revision=revision), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / f"{cve}.md"
                inventory = Path(directory) / "github.txt"
                path.write_text("#### Github\nNo PoCs found on GitHub currently.\n")
                repo = {"nameWithOwner": name, "url": url,
                        "defaultBranchRef": {"target": {"oid": revision}}}
                with patch.object(sys, "argv", ["sync"]), patch.dict(os.environ, {"GITHUB_TOKEN": "test"}), \
                        patch.object(sync_pocingithub, "GITHUB_LIST", inventory), \
                        patch.object(sync_pocingithub, "candidates", return_value={cve: {url}}), \
                        patch.object(sync_pocingithub, "already_linked", return_value={cve: (path, set())}), \
                        patch.object(sync_pocingithub, "describe", return_value={name: repo}), \
                        patch.object(sync_pocingithub, "qualifying_repo_cves", return_value={cve}) as qualify, \
                        patch.object(sync_pocingithub, "attach_source_artifacts"), \
                        patch.object(sync_pocingithub, "ensure_cve_entries", return_value=(set(), set())), \
                        patch.object(sync_pocingithub.source_artifacts, "exclusion_rows", return_value=[{
                            "cve": cve, "repository": name, "revision": rejected,
                            "revision_scoped": True,
                        }]), \
                        patch.object(sync_pocingithub.source_artifacts, "excluded_cves",
                                     side_effect=lambda _name, head: {cve} if head == rejected else set()), \
                        patch("link_health.unavailable", return_value=False):
                    self.assertEqual(sync_pocingithub.main(), 0)
                self.assertEqual(qualify.called, expected)
                self.assertEqual(inventory.exists(), expected)
                if expected:
                    pinned = f"{url}/tree/{newer}"
                    self.assertEqual(sync_pocingithub.section_links(path.read_text(), "#### Github"), [pinned])
                    self.assertEqual(inventory.read_text(), f"{cve} - {pinned}\n")


if __name__ == "__main__":
    unittest.main()
