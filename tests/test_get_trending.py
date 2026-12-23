from __future__ import annotations

import hashlib
import http.client
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("getTrending", str(ROOT / ".github" / "getTrending.py"))
trending = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trending)
sys.path.insert(0, str(ROOT / "scripts"))

import sync_collections
import build_site

NOW = datetime.now(timezone.utc)
CVE = f"CVE-{NOW.year}-21589"
ALIAS = re.compile(r'(r\d+): repository\(owner: "[^"]*", name: "([^"]*)"\)')
EMPTY = {"readmeMd": {"text": "Soon"}, "root": {"entries": [{"name": "README.md", "type": "blob"}]}}


class IncompleteBody(io.BytesIO):
    def read(self, size=-1):
        raise http.client.IncompleteRead(b"", 504104)


class ResetBody(io.BytesIO):
    def read(self, size=-1):
        raise ConnectionResetError("connection reset during response body")


def stamp(days: float) -> str:
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def repo(full_name: str, created: object, stars: int = 0, description: str = "Proof of concept") -> dict:
    return {
        "full_name": full_name,
        "name": full_name.split("/", 1)[1],
        "html_url": f"https://github.com/{full_name}",
        "description": description,
        "stargazers_count": stars,
        "created_at": created,
        "pushed_at": stamp(0.1),
    }


def gate(query: str, token: str) -> dict:
    """GraphQL content for the real PoC gate: a README and an exploit at the root."""
    return {
        alias: {
            "readmeMd": {"text": f"Proof of concept for {name}"},
            "root": {"entries": [{"name": "exploit.py", "type": "blob"}]},
        }
        for alias, name in ALIAS.findall(query)
    }


def shipped(names: list[str], token: str, paths: dict | None = None) -> dict[str, str]:
    return {name: stamp(0.2) for name in names}


def released(rows, token, paths, ledger):
    for item in rows:
        value = item.get("first_artifact_at", item.get("created_at"))
        item.update(_released=value if trending.releases.timestamp(value) else None, _basis="commit")


def finds(rows: list[dict]):
    """Stand in for search: every query finds rows, and reports them as it reads them."""
    def search(_query, *, observer=None, **_kwargs):
        for row in rows:
            if observer is not None:
                observer(row)
        return len(rows), rows

    return search


def run_landed(rows: list[dict], dates: dict[str, str]) -> tuple[list[str], list[str]]:
    """Run the landed lane over search rows. A repository with a code date in
    dates carries an exploit; any other is an empty placeholder the real gate
    rejects. Returns the listed names and every name the gate was asked about."""
    asked: list[str] = []

    def graphql(query: str, token: str) -> dict:
        found = gate(query, token)
        for alias, name in ALIAS.findall(query):
            asked.append(name)
            if name not in dates:
                found[alias] = EMPTY
        return found

    def released_dates(rows, token, paths, ledger):
        for row in rows:
            row.update(_released=dates[row["name"]], _basis="commit")

    with patch.multiple(trending, search=finds(rows), load_reviews=lambda: [], graphql=graphql, release_dates=released_dates,
                        published_repositories=lambda rows: rows), \
            redirect_stdout(io.StringIO()):
        listed = trending.just_landed("", {})
    return [found["name"] for found in listed], asked


def pushed_rows(owner: str, first: int, count: int, created: float, newest: float) -> list[dict]:
    """Repositories created days ago, last pushed from newest days ago, older by
    a quarter hour each."""
    return [
        dict(repo(f"{owner}/CVE-2025-{first + i}", stamp(created)), pushed_at=stamp(newest + 0.01 * i))
        for i in range(count)
    ]


class JustLandedTests(unittest.TestCase):
    def test_indexed_old_cve_with_old_push_receives_release_inspection(self) -> None:
        candidate = {"cve": "CVE-2019-13358", "_cve": "CVE-2019-13358", "_index_pending": True,
                     "full_name": "researcher/CVE-2019-13358", "name": "CVE-2019-13358",
                     "html_url": "https://github.com/researcher/CVE-2019-13358",
                     "_requested_url": "https://github.com/researcher/CVE-2019-13358"}
        inspected = []

        def contents(query, token):
            data = gate(query, token)
            for value in data.values():
                value.update(description="CVE-2019-13358 proof of concept",
                             createdAt=stamp(0.5), pushedAt=stamp(100),
                             isFork=False, isPrivate=False, stargazerCount=0)
            return data

        def dated(rows, token, paths, ledger):
            inspected.extend(rows)
            for row in rows:
                row.update(_released=row["created_at"], _basis="created")

        with patch.multiple(trending, search=lambda query, **kwargs: (0, []), load_reviews=lambda: [],
                            graphql=contents, release_dates=dated,
                            published_repositories=lambda rows: rows), redirect_stdout(io.StringIO()):
            landed = trending.just_landed("", {}, index_pending=[candidate])
        self.assertEqual([row["cve"] for row in landed], ["CVE-2019-13358"])
        self.assertEqual(inspected[0]["created_at"], stamp(0.5))
        self.assertEqual(inspected[0]["pushed_at"], stamp(100))

    def test_indexed_artifact_scope_keeps_exact_path_and_resolved_revision(self) -> None:
        sha = "a" * 40
        root = "https://github.com/researcher/CVE-2024-4577"
        self.assertEqual(trending.indexed_artifact_path(root, "main"), ("", None))
        self.assertEqual(trending.indexed_artifact_path(root + f"/tree/{sha}", "main"),
                         ("", sha))
        sha256 = "b" * 64
        self.assertEqual(trending.indexed_artifact_path(root + f"/tree/{sha256}", "main"),
                         ("", sha256))
        self.assertEqual(trending.indexed_artifact_path(root + f"/blob/{sha}/src/exploit.py", "main"),
                         ("src/exploit.py", sha))
        self.assertEqual(trending.indexed_artifact_path(root + "/tree/main/CVE-2024-4577", "main"),
                         ("CVE-2024-4577", None))
        self.assertEqual(trending.indexed_artifact_path(root + "/tree/feature/fix/poc", "feature/fix"),
                         ("poc", None))
        self.assertIsNone(trending.indexed_artifact_path(root + "/tree/feature/fix/poc", "main"))
        self.assertIsNone(trending.indexed_artifact_path(root + "/releases/tag/v1", "main"))

    def test_pinned_index_file_is_dated_even_after_current_head_loses_cve_context(self) -> None:
        cve, name, revision = "CVE-2018-15705", "tenable/poc", "a" * 40
        path = "advantech/webaccess_scada/webaccess_832_cve-2018-15705.py"
        url = f"https://github.com/{name}/blob/{revision}/{path}"
        candidate = {"cve": cve, "_cve": cve, "_index_pending": True,
                     "full_name": name, "name": "poc", "html_url": f"https://github.com/{name}",
                     "_requested_url": url}
        content = {"description": "Security research collection", "readmeMd": {"text": "General research"},
                   "root": {"entries": [{"name": "advantech", "type": "tree"}]},
                   "defaultBranchRef": {"name": "main", "target": {"oid": "b" * 40}},
                   "createdAt": stamp(0.5), "pushedAt": stamp(100)}
        with patch.object(trending, "graphql", return_value={"r0": content}), \
                patch.object(trending, "attach_source_artifacts"):
            accepted, paths = trending.qualifying_repositories([candidate], "test")
            root_candidate = {**candidate, "_requested_url": f"https://github.com/{name}"}
            self.assertEqual(trending.qualifying_repositories([root_candidate], "test")[0], [])
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0]["revision"], revision)
        self.assertEqual(paths[(name, cve, url)], [path])
        ledger = trending.releases.Ledger()
        evidence = {"created": stamp(0.5), "pushed_at": stamp(100), "commit": stamp(101),
                    "sha": "c" * 40, "commit_verified": True,
                    "history_version": trending.releases.HISTORY_VERSION}
        with patch.object(trending.releases, "GitHubHistory") as history, \
                patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect:
            history.return_value.qualifying.return_value = [{"path": path}]
            history.return_value.blob.return_value = b"# CVE-2018-15705 and CVE-2018-15707\nrequests.post(target, data=payload)\n"
            trending.release_dates(accepted, "test", paths, ledger)
        self.assertEqual(accepted[0]["_released"], stamp(0.5))
        self.assertEqual(accepted[0]["_basis"], "created")
        inspect.assert_called_once()
        self.assertIs(inspect.call_args.kwargs["history"], history.return_value)

    def test_pinned_index_file_requires_exact_cve_in_path_or_source(self) -> None:
        cve, name, revision = "CVE-2024-4577", "researcher/collection", "a" * 40
        path = "poc.py"
        url = f"https://github.com/{name}/blob/{revision}/{path}"
        candidate = {"cve": cve, "_cve": cve, "_index_pending": True,
                     "full_name": name, "name": "collection", "html_url": f"https://github.com/{name}",
                     "_requested_url": url}
        content = {"description": "Security research collection", "readmeMd": {"text": "General research"},
                   "root": {"entries": [{"name": path, "type": "blob"}]},
                   "defaultBranchRef": {"name": "main", "target": {"oid": "b" * 40}}}
        with patch.object(trending, "graphql", return_value={"r0": content}), \
                patch.object(trending, "attach_source_artifacts"):
            accepted, paths = trending.qualifying_repositories([candidate], "test")
        self.assertEqual(len(accepted), 1)
        ledger = trending.releases.Ledger()
        with patch.object(trending.releases, "GitHubHistory") as history, \
                patch.object(trending.releases, "current_repository_evidence") as inspect:
            history.return_value.qualifying.return_value = [{"path": path}]
            history.return_value.blob.return_value = b"# CVE-2024-1111\nrequests.post(target, data=payload)\n"
            trending.release_dates(accepted, "test", paths, ledger)
        inspect.assert_not_called()
        self.assertIsNone(accepted[0]["_released"])
        self.assertEqual(ledger[trending.releases.key(cve, url)]["basis"], "pending")

    def test_reviewed_pinned_file_without_literal_cve_uses_exact_reviewed_bytes(self) -> None:
        cve, name, revision, path = "CVE-2024-4577", "researcher/collection", "a" * 40, "poc.py"
        url = f"https://github.com/{name}/blob/{revision}/{path}"
        candidate = {"cve": cve, "_cve": cve, "_index_pending": True,
                     "full_name": name, "name": "collection", "html_url": f"https://github.com/{name}",
                     "_requested_url": url}
        content = {"description": "Security research collection", "readmeMd": {"text": "General research"},
                   "root": {"entries": [{"name": path, "type": "blob"}]},
                   "defaultBranchRef": {"name": "main", "target": {"oid": "b" * 40}}}
        with patch.object(trending, "graphql", return_value={"r0": content}), \
                patch.object(trending, "attach_source_artifacts"):
            accepted, paths = trending.qualifying_repositories([candidate], "test")
        self.assertEqual(len(accepted), 1)
        source = b"import requests\nrequests.post(target, data={'payload': 'trigger'})\n"
        approved = {"cve": cve, "repository": name, "path": path,
                    "revision": revision, "sha256": hashlib.sha256(source).hexdigest()}
        evidence = {"commit": stamp(1), "commit_verified": True,
                    "history_version": trending.releases.HISTORY_VERSION}
        for digest, expected in ((approved["sha256"], "commit"), ("0" * 64, "pending")):
            with self.subTest(digest=digest):
                ledger = trending.releases.Ledger()
                with patch.object(trending.releases, "GitHubHistory") as history, \
                        patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect, \
                        patch.object(trending, "HISTORY_REMAINING", 1):
                    history.return_value.reviews = [{**approved, "sha256": digest}]
                    history.return_value.qualifying.return_value = [{"path": path}]
                    history.return_value.blob.return_value = source
                    trending.release_dates(accepted, "test", paths, ledger)
                self.assertEqual(ledger[trending.releases.key(cve, url)]["basis"], expected)
                self.assertEqual(inspect.call_count, int(expected == "commit"))

    def test_reviewed_86mb_pinned_file_is_attributed_without_blob_download(self) -> None:
        cve, name = "CVE-2019-5786", "25s001/ISproject"
        revision, path = "6d53531b6a113dccc5feecb98340b34f71aa7c2e", "poc.zip"
        oid, size = "0b3fc90d01c48c5faff0b3cdff1997e963785c84", 86_861_809
        url = f"https://github.com/{name}/blob/{revision}/{path}"
        candidate = {"cve": cve, "_cve": cve, "_index_pending": True,
                     "full_name": name, "name": "ISproject", "html_url": f"https://github.com/{name}",
                     "_requested_url": url}
        content = {"description": "Reviewed exploit chain", "readmeMd": {"text": "General research"},
                   "root": {"entries": [{"name": path, "type": "blob"}]},
                   "defaultBranchRef": {"name": "main", "target": {"oid": revision}}}
        with patch.object(trending, "graphql", return_value={"r0": content}), \
                patch.object(trending, "attach_source_artifacts"):
            accepted, paths = trending.qualifying_repositories([candidate], "test")
        reviewed = {"cve": cve, "repository": name, "path": path, "revision": revision,
                    "sha256": "13a82d57f4b955efb002b2df3308091267b94e3a39d7b8938217fe1ee76031f3",
                    "bytes": size, "git_oid": oid}
        evidence = {"commit": stamp(1), "sha": revision, "commit_verified": True,
                    "history_version": trending.releases.HISTORY_VERSION,
                    "history_paths": [path], "history_blobs": {path: oid}}
        ledger = trending.releases.Ledger()
        with patch.object(trending.releases, "GitHubHistory") as history, \
                patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect, \
                patch.object(trending, "HISTORY_REMAINING", 1):
            history.return_value.reviews = [reviewed]
            history.return_value.qualifying.return_value = [
                {"path": path, "size": size, "sha": oid}]
            history.return_value.blob.side_effect = AssertionError("large blob download")
            trending.release_dates(accepted, "test", paths, ledger)
        self.assertEqual(ledger[trending.releases.key(cve, url)]["released"], stamp(1))
        history.return_value.blob.assert_not_called()
        inspect.assert_called_once()

    def test_shared_repository_keeps_per_cve_root_and_reviewed_release_paths(self) -> None:
        from source_artifacts import ArtifactEvidence

        name = "researcher/mixed-pocs"
        first, second, reviewed = "CVE-2024-1111", "CVE-2024-2222", "CVE-2024-3333"
        first_path, second_path = f"{first}.py", f"{second}.py"
        artifact = ArtifactEvidence(reviewed, name, "reviewed/poc.py", "a" * 40,
                                    "b" * 64, "test-review")
        candidates = [dict(repo(name, stamp(1)), cve=cve)
                      for cve in (first, second, reviewed)]
        content = {"description": "Research proof of concept collection",
                   "readmeMd": {"text": f"Proof of concept for {first}, {second}, and {reviewed}"},
                   "root": {"entries": [{"name": first_path, "type": "blob"},
                                        {"name": second_path, "type": "blob"}]},
                   "defaultBranchRef": {"name": "main", "target": {"oid": "c" * 40}}}

        def attach(target, *args, **kwargs):
            target["_source_artifacts"] = (artifact,)

        with patch.object(trending, "graphql", return_value={f"r{i}": content for i in range(3)}), \
                patch.object(trending, "attach_source_artifacts", side_effect=attach), \
                patch.object(trending, "reviewed_cves", return_value={reviewed}):
            accepted, paths = trending.qualifying_repositories(candidates, "test")
        self.assertEqual([row["cve"] for row in accepted], [first, second, reviewed])
        self.assertEqual([paths[(name, cve)][0] for cve in (first, second, reviewed)],
                         [first_path, second_path, artifact.path])
        self.assertEqual(set(paths[name]), {first_path, second_path, artifact.path})

        selected = {}

        def evidence(row, selected_paths, headers, **kwargs):
            selected[row["cve"]] = selected_paths
            return {"commit": stamp(1), "commit_verified": True,
                    "history_version": trending.releases.HISTORY_VERSION}

        with patch.object(trending.releases, "current_repository_evidence", side_effect=evidence), \
                patch.object(trending, "HISTORY_REMAINING", 3):
            trending.release_dates(accepted, "test", paths, trending.releases.Ledger())
        self.assertEqual([selected[cve][0] for cve in (first, second, reviewed)],
                         [first_path, second_path, artifact.path])

    def test_pinned_files_for_same_repo_and_cve_keep_separate_history_paths(self) -> None:
        cve, name, revision = "CVE-2024-4577", "researcher/collection", "a" * 40
        paths = ["CVE-2024-4577/exploit.py", "other.py"]
        urls = [f"https://github.com/{name}/blob/{revision}/{path}" for path in paths]
        candidates = [{"cve": cve, "_cve": cve, "_index_pending": True,
                       "full_name": name, "name": "collection", "html_url": f"https://github.com/{name}",
                       "_requested_url": url} for url in urls]
        content = {"description": "Security research collection", "readmeMd": {"text": "General research"},
                   "root": {"entries": [{"name": "other.py", "type": "blob"}]},
                   "defaultBranchRef": {"name": "main", "target": {"oid": "b" * 40}}}
        with patch.object(trending, "graphql", return_value={"r0": content, "r1": content}), \
                patch.object(trending, "attach_source_artifacts"):
            accepted, selected = trending.qualifying_repositories(candidates, "test")
        self.assertEqual(len(accepted), 2)
        self.assertEqual([selected[(name, cve, url)] for url in urls], [[path] for path in paths])

        ledger = trending.releases.Ledger()
        evidence = {"commit": stamp(1), "commit_verified": True, "created": stamp(50),
                    "history_version": trending.releases.HISTORY_VERSION}
        with patch.object(trending.releases, "GitHubHistory") as history, \
                patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect, \
                patch.object(trending, "HISTORY_REMAINING", 2):
            history.return_value.qualifying.side_effect = lambda _name, _revision, scoped, _cve: [
                {"path": scoped[0]}]
            history.return_value.blob.side_effect = lambda _name, entry: (
                b"# exploit code" if entry["path"] == paths[0] else b"# unrelated source")
            trending.release_dates(accepted, "test", selected, ledger)
        self.assertEqual(inspect.call_count, 1)
        self.assertEqual(inspect.call_args.args[1], [paths[0]])
        self.assertEqual([call.args[2] for call in history.return_value.qualifying.call_args_list],
                         [[path] for path in paths])
        self.assertEqual(ledger[trending.releases.key(cve, urls[0])]["released"], stamp(1))
        self.assertEqual(ledger[trending.releases.key(cve, urls[1])]["basis"], "pending")

    def test_rejected_pending_path_is_checked_separately_from_accepted_path(self) -> None:
        cve, name, revision = "CVE-2024-4577", "researcher/collection", "a" * 40
        valid = f"https://github.com/{name}/blob/{revision}/{cve}/exploit.py"
        invalid = f"https://github.com/{name}/releases/tag/v1"
        pending = [{"cve": cve, "_cve": cve, "_index_pending": True,
                    "full_name": name, "name": "collection", "html_url": f"https://github.com/{name}",
                    "_requested_url": url} for url in (valid, invalid)]
        content = {"description": "Security research collection", "readmeMd": {"text": "General research"},
                   "root": {"entries": [{"name": "exploit.py", "type": "blob"}]},
                   "defaultBranchRef": {"name": "main", "target": {"oid": "b" * 40}}}

        def dated(rows, _token, _paths, _ledger):
            for row in rows:
                row["_released"] = stamp(0.5)

        ledger = trending.releases.Ledger()
        with patch.multiple(trending, search=lambda query, **kwargs: (0, []), load_reviews=lambda: [],
                            graphql=lambda query, token: {"r0": content, "r1": content},
                            attach_source_artifacts=lambda *args, **kwargs: None,
                            published_repositories=lambda rows: rows, release_dates=dated), \
                redirect_stdout(io.StringIO()):
            trending.just_landed("test", ledger, index_pending=pending)
        self.assertNotIn(trending.releases.key(cve, valid), ledger)
        self.assertIn("gate_checked", ledger[trending.releases.key(cve, invalid)])

    def test_indexed_tree_candidate_uses_the_tree_not_unrelated_root_code(self) -> None:
        cve, name = "CVE-2026-21250", "researcher/CVE-2026-21250"
        requested = f"https://github.com/{name}/tree/main/{cve}"
        candidate = {"cve": cve, "_cve": cve, "_index_pending": True,
                     "full_name": name, "name": cve, "html_url": f"https://github.com/{name}",
                     "_requested_url": requested}

        def contents(query, token):
            data = gate(query, token)
            for value in data.values():
                value["defaultBranchRef"] = {"name": "main", "target": {"oid": "b" * 40}}
            return data

        with patch.object(trending, "graphql", side_effect=contents):
            accepted, paths = trending.qualifying_repositories([candidate], "test")
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0]["_artifact_url"], requested)
        self.assertEqual(paths[(name, cve, requested)], [cve])

    def test_unverified_index_pairs_are_durable_release_candidates(self) -> None:
        urls = [f"https://github.com/researcher/CVE-2024-{number}" for number in (1111, 2222, 3333)]
        cves = [f"CVE-2024-{number}" for number in (1111, 2222, 3333)]
        with tempfile.TemporaryDirectory() as directory:
            index = Path(directory) / "github.txt"
            index.write_text("".join(f"{cve} - {url}\n" for cve, url in zip(cves, urls)))
            ledger = {trending.releases.key(cves[1], urls[1]):
                      {"seen": stamp(1), "released": None},
                      trending.releases.key(cves[2], urls[2]):
                      {"seen": stamp(1), "released": stamp(0.5)}}
            with patch.object(trending, "GITHUB_INDEX", str(index)):
                rows = trending.unverified_index_candidates(ledger)
        self.assertEqual([row["cve"] for row in rows], cves[:2])
        self.assertTrue(all(row["_index_pending"] for row in rows))

    def test_rejected_official_cve_never_consumes_release_history_budget(self) -> None:
        cve = "CVE-2026-0766"
        with tempfile.TemporaryDirectory() as directory:
            index = Path(directory) / "github.txt"
            index.write_text(f"{cve} - https://github.com/researcher/{cve}\n")
            with patch.object(trending, "GITHUB_INDEX", str(index)), \
                    patch.object(build_site, "load_metadata", return_value={cve: {"rejected": True}}):
                self.assertEqual(trending.unverified_index_candidates({}), [])

    def test_rejected_index_candidate_cools_down_without_blocking_next_pair(self) -> None:
        cve = "CVE-2024-1111"
        url = "https://github.com/researcher/CVE-2024-1111"
        pending = {"cve": cve, "_cve": cve, "_index_pending": True,
                   "full_name": "researcher/CVE-2024-1111", "name": "CVE-2024-1111",
                   "html_url": url, "_requested_url": url}
        ledger = {}
        with patch.multiple(trending, search=lambda query, **kwargs: (0, []), load_reviews=lambda: [],
                            qualifying_repositories=lambda rows, token: ([], {}),
                            published_repositories=lambda rows: rows,
                            release_dates=lambda *args: None), redirect_stdout(io.StringIO()):
            self.assertEqual(trending.just_landed("", ledger, index_pending=[pending]), [])
        self.assertIn("gate_checked", ledger[trending.releases.key(cve, url)])
        with tempfile.TemporaryDirectory() as directory:
            index = Path(directory) / "github.txt"
            index.write_text(f"{cve} - {url}\n")
            with patch.object(trending, "GITHUB_INDEX", str(index)):
                self.assertEqual(trending.unverified_index_candidates(ledger), [])

    def test_sustained_new_index_rows_leave_a_slot_for_old_unchecked_pairs(self) -> None:
        rows = [(f"CVE-2026-{5000 + i}", f"https://github.com/new/CVE-2026-{5000 + i}")
                for i in range(7)]
        rows += [(f"CVE-2024-{1000 + i}", f"https://github.com/old/CVE-2024-{1000 + i}")
                 for i in range(6)]
        ledger = {trending.releases.key(cve, url): {"seen": stamp(i + 1), "released": None}
                  for i, (cve, url) in enumerate(rows[7:])}
        with tempfile.TemporaryDirectory() as directory:
            index = Path(directory) / "github.txt"
            index.write_text("".join(f"{cve} - {url}\n" for cve, url in rows))
            with patch.object(trending, "GITHUB_INDEX", str(index)):
                selected = trending.unverified_index_candidates(ledger)
        self.assertEqual(len(selected), trending.INDEX_HISTORY_LIMIT)
        self.assertIn("CVE-2024-1005", {row["cve"] for row in selected})

    def test_newer_readme_candidates_are_judged_before_early_stop(self) -> None:
        named = [dict(repo(f"named/CVE-2025-{1000 + i}", stamp(5)),
                      pushed_at=stamp(2), released_at=stamp(2)) for i in range(20)]
        readme = [dict(repo(f"generic/poc-{i}", stamp(1), description="General source"),
                       pushed_at=stamp(0.1), released_at=stamp(0.1), target=f"CVE-2025-{2000 + i}")
                  for i in range(15)]
        judged = []

        def qualify(batch, token):
            judged.extend(row["full_name"] for row in batch)
            for row in batch:
                row["cve"] = row.get("target") or trending.cve_of(row)
            return batch, {}

        def date(rows, token, paths, ledger):
            for row in rows:
                row.update(_released=row["released_at"], _basis="commit")

        with patch.multiple(trending, search=finds(named + readme),
                            load_reviews=lambda: [], qualifying_repositories=qualify,
                            published_repositories=lambda rows: rows, release_dates=date), \
                redirect_stdout(io.StringIO()):
            landed = trending.just_landed("", {})
        self.assertEqual({row["full_name"] for row in landed},
                         {row["full_name"] for row in readme[:trending.LANDED_ROWS]})
        self.assertEqual(len([name for name in judged if name.startswith("generic/")]), len(readme))

    def test_lists_new_repositories_for_any_cve_year_once(self) -> None:
        rows = [
            repo("example/CVE-2019-0708-poc", stamp(1)),
            dict(repo("example/CVE-2021-44228-rce", stamp(400)), first_artifact_at=stamp(0.5)),
            repo("example/cve-exploits", stamp(1), description="Exploit for CVE-2021-44228"),
            repo("example/CVE-2024-1111", None),
            repo("example/CVE-2024-2222", "last week"),
            repo(f"Example/{CVE}", stamp(1), stars=5),
            repo(f"example/{CVE.lower()}", stamp(1)),
        ]
        queries: list[str] = []

        def search(query: str, *, observer, **kwargs) -> tuple[int, list[dict]]:
            queries.append(query)
            for row in rows:
                observer(row)
            return len(rows), rows

        with patch.multiple(trending, search=search, load_reviews=lambda: [], graphql=gate, release_dates=released, published_repositories=lambda rows: rows), \
                redirect_stdout(io.StringIO()):
            landed = trending.just_landed("", {})

        self.assertCountEqual(
            [found["full_name"] for found in landed],
            ["example/CVE-2019-0708-poc", "example/CVE-2021-44228-rce", "example/cve-exploits", f"Example/{CVE}"],
        )
        self.assertEqual(sum("in:readme" in query for query in queries), 4)
        self.assertEqual(sum("in:name" in query for query in queries), trending.LANDED_DAYS + 1)
        self.assertNotRegex(queries[0], r"created:|language:|stars:|CVE-\d{4}")

    def test_only_the_name_search_is_asked_day_by_day(self) -> None:
        end = NOW.date()
        start = end - timedelta(days=2)
        days: list[str] = []
        readme: list[str] = []

        def search(query: str, *, observer=None, **kwargs) -> tuple[int, list[dict]]:
            if "in:readme" in query:
                self.assertNotIn("most", kwargs)
                readme.append(query)
                return 0, []
            self.assertEqual(kwargs["most"], trending.SEARCH_LIMIT)
            days.append(re.search(r"pushed:(\S+)", query).group(1))
            row = repo(f"acme/CVE-{NOW.year}-{1000 + len(days)}", stamp(1))
            observer(row)
            return 1, [row]

        with patch.object(trending, "search", side_effect=search), \
                patch.object(trending, "load_reviews", return_value=[]), \
                redirect_stdout(io.StringIO()):
            total, found = trending.search_candidates("CVE", f"pushed:>={start}", window=(start, end))

        self.assertEqual(days, [f"{day}T00:00:00Z..{day}T23:59:59Z"
                                for day in (start, start + timedelta(days=1), end)])
        self.assertEqual((total, len(found), len(readme)), (3, 3, 4))

    def test_a_busy_day_is_halved_until_every_part_fits(self) -> None:
        day = NOW.date()
        midnight = datetime.combine(day, datetime.min.time(), tzinfo=timezone.utc)
        # 2,600 pushes, 1,500 of them between 21:00 and 21:25.
        moments = ([midnight + timedelta(seconds=78 * index) for index in range(1100)]
                   + [midnight + timedelta(hours=21, seconds=index) for index in range(1500)])
        asked: list[tuple[datetime, datetime]] = []

        def search(query: str, *, most, observer) -> tuple[int, list[dict]]:
            low, high = (datetime.fromisoformat(value.replace("Z", "+00:00"))
                         for value in re.search(r"pushed:(\S+)\.\.(\S+)", query).groups())
            rows = [{"id": index + 1, "full_name": f"acme/{index}"}
                    for index, moment in enumerate(moments) if low <= moment <= high]
            if len(rows) > most:
                raise trending.SearchSaturated("capped")
            asked.append((low, high))
            for row in rows:
                observer(row)
            return len(rows), rows

        query = f'"CVE" in:name,description,topics pushed:>={day} fork:false'
        with patch.object(trending, "search", side_effect=search):
            total, rows = trending.search_window(query, day, day)
        self.assertEqual((total, len({row["id"] for row in rows})), (2600, 2600))
        self.assertEqual(asked[0][0], midnight)
        self.assertEqual(asked[-1][1], midnight + timedelta(days=1, seconds=-1))
        for (_, high), (low, _) in zip(asked, asked[1:]):
            self.assertEqual(low - high, timedelta(seconds=1))

        with patch.object(trending, "search", side_effect=trending.SearchSaturated("still capped")) as search:
            with self.assertRaisesRegex(trending.SearchSaturated, "still capped"):
                trending.search_window(query, day, day)
        self.assertLess(search.call_count, 15)

    def test_empty_placeholders_cannot_crowd_out_fresh_pocs(self) -> None:
        empty = pushed_rows("spam", 5000, 45, created=1, newest=0.01)
        real = pushed_rows("acme", 1000, 12, created=3, newest=1)
        listed, asked = run_landed(empty + real, {row["name"]: row["pushed_at"] for row in real})
        self.assertEqual(listed, [row["name"] for row in real[:trending.LANDED_ROWS]])
        self.assertEqual(len(asked), len(empty + real))

    def test_new_creation_with_imported_old_push_is_not_skipped(self) -> None:
        rows = pushed_rows("acme", 1000, 21, created=5, newest=2)
        newcomer = rows[-1]
        newcomer["created_at"] = stamp(0.1)
        dates = {row["name"]: stamp(1) for row in rows[:-1]}
        dates[newcomer["name"]] = newcomer["created_at"]
        listed, asked = run_landed(rows, dates)
        self.assertIn(newcomer["name"], asked)
        self.assertEqual(listed[0], newcomer["name"])

    def test_judging_stops_once_no_later_push_can_place(self) -> None:
        rows = pushed_rows("acme", 1000, 30, created=3, newest=0.01)
        listed, asked = run_landed(rows, {row["name"]: row["pushed_at"] for row in rows})
        self.assertEqual(listed, [row["name"] for row in rows[:trending.LANDED_ROWS]])
        self.assertEqual(len(asked), trending.LANDED_BATCH)

    def test_a_later_push_that_can_still_place_is_judged(self) -> None:
        # The newest pushes only touched paperwork; their code is days old.
        touched = pushed_rows("acme", 1000, 20, created=6, newest=0.01)
        newer = pushed_rows("acme", 2000, 10, created=3, newest=1)
        dates = {row["name"]: stamp(5) for row in touched}
        dates.update({row["name"]: row["pushed_at"] for row in newer})
        listed, asked = run_landed(touched + newer, dates)
        self.assertEqual(listed, [row["name"] for row in newer])
        self.assertEqual(len(asked), 30)

    def test_judging_is_capped(self) -> None:
        rows = pushed_rows("spam", 5000, trending.LANDED_LIMIT + 50, created=3, newest=0.001)
        self.assertEqual(run_landed(rows, {}), ([], [row["name"] for row in rows[:trending.LANDED_LIMIT]]))

    def test_one_failed_search_keeps_the_other_searches_candidates(self) -> None:
        rows = pushed_rows("acme", 1000, 3, created=3, newest=0.01)

        def search(query: str, **kwargs) -> tuple[int, list[dict]]:
            if "reproducer" in query:
                raise RuntimeError("GitHub returned incomplete results")
            return finds(rows)(query, **kwargs)

        with patch.multiple(trending, search=search, load_reviews=lambda: [], graphql=gate, release_dates=released,
                            published_repositories=lambda rows: rows, INCOMPLETE=[], SUMMARY=[]), \
                redirect_stdout(io.StringIO()) as log, redirect_stderr(io.StringIO()) as errors:
            listed = trending.just_landed("", {})
            lanes = list(trending.INCOMPLETE)
        self.assertCountEqual([row["full_name"] for row in listed], [row["full_name"] for row in rows])
        self.assertEqual(lanes, ["just landed"])
        self.assertIn("reproducer in:readme: RuntimeError: GitHub returned incomplete results", log.getvalue())
        self.assertIn("Traceback", errors.getvalue())

    def test_spent_budget_stops_judging_and_keeps_the_rows_already_found(self) -> None:
        real = pushed_rows("acme", 1000, 5, created=3, newest=0.01)
        empty = pushed_rows("spam", 5000, 30, created=1, newest=0.06)
        asked: list[str] = []

        def graphql(query: str, token: str) -> dict:
            if asked:
                raise trending.OutOfTime("time budget spent before a GitHub GraphQL query")
            found = gate(query, token)
            for alias, name in ALIAS.findall(query):
                asked.append(name)
                if name.startswith("CVE-2025-5"):
                    found[alias] = EMPTY
            return found

        with patch.multiple(trending, search=finds(real + empty), load_reviews=lambda: [],
                            graphql=graphql, release_dates=released, published_repositories=lambda rows: rows,
                            INCOMPLETE=[], SUMMARY=[]), \
                redirect_stdout(io.StringIO()) as log:
            listed = trending.just_landed("", {})
            lanes = list(trending.INCOMPLETE)
        self.assertCountEqual([row["name"] for row in listed], [row["name"] for row in real])
        self.assertEqual((len(asked), lanes), (trending.LANDED_BATCH, ["just landed"]))
        self.assertIn("kept 5 rows from 20 judged candidates", log.getvalue())

    def test_readme_only_cve_is_classified_for_the_requested_year(self) -> None:
        candidate = repo("researcher/widget-poc", stamp(1), stars=100)
        content = {"readmeMd": {"text": f"PoCs for {CVE}. Related CVE-2025-9999."},
                   "root": {"entries": [{"name": "poc.py", "type": "blob"}]}}
        with patch.object(trending, "graphql", return_value={"r0": content}):
            accepted, paths = trending.qualifying_repositories([{**candidate, "_year": NOW.year}], "test")
        self.assertEqual([row["cve"] for row in accepted], [CVE])
        self.assertIn("poc.py", paths[candidate["full_name"]])

    def test_description_cve_does_not_bypass_defensive_checker_gate(self) -> None:
        candidate = repo("researcher/widget-checker", stamp(1), stars=500,
                         description=f"Version checker for {CVE}")
        content = {"readmeMd": {"text": f"Checks installed version for {CVE}"},
                   "root": {"entries": [{"name": "check.py", "type": "blob"}]}}
        with patch.object(trending, "graphql", return_value={"r0": content}):
            accepted, _ = trending.qualifying_repositories([candidate], "test")
        self.assertEqual(accepted, [])

    def test_topic_only_cve_is_classified_with_the_same_poc_gate(self):
        candidate = repo('researcher/widget-poc', stamp(1), stars=5, description='Proof of concept')
        candidate['topics'] = [CVE.lower()]
        content = {'readmeMd': {'text': 'Reproduction instructions'},
                   'root': {'entries': [{'name': 'poc.py', 'type': 'blob'}]}}
        with patch.object(trending, 'graphql', return_value={'r0': content}):
            accepted, _ = trending.qualifying_repositories([candidate], 'test')
        self.assertEqual([row['cve'] for row in accepted], [CVE])
        candidate = repo('researcher/widget-checker', stamp(1), stars=5, description='Version checker')
        candidate['topics'] = [CVE.lower()]
        with patch.object(trending, 'graphql', return_value={'r0': content}):
            accepted, _ = trending.qualifying_repositories([candidate], 'test')
        self.assertEqual(accepted, [])

    def test_preferred_readme_retains_its_real_release_path(self):
        candidate = repo('researcher/widget-poc', stamp(1), stars=5)
        content = {'root': {'entries': [{'name': 'Readme.md', 'type': 'blob'}]},
                   'readmeTitle': {'text': f'PoC for {CVE}:\n```sh\ncurl -d "trigger=1" http://localhost/\n```'}}
        with patch.object(trending, 'graphql', return_value={'r0': content}) as fetch:
            accepted, paths = trending.qualifying_repositories([candidate], 'test')
        fetch.assert_called_once()
        self.assertIn('HEAD:Readme.md', fetch.call_args.args[0])
        self.assertEqual([row['cve'] for row in accepted], [CVE])
        self.assertEqual(paths[candidate['full_name']], ['Readme.md'])

    def test_collection_metadata_cannot_assign_shared_stars_to_one_cve(self) -> None:
        candidate = repo("researcher/mixed-pocs", stamp(1), stars=900,
                         description=f"Research PoCs including {CVE}")
        content = {"readmeMd": {"text": f"PoCs for {CVE}. " + " ".join(
            f"CVE-{year}-1234" for year in range(2019, 2025))},
            "root": {"entries": [{"name": "exploit.py", "type": "blob"}]}}
        with patch.object(trending, "graphql", return_value={"r0": content}):
            accepted, paths = trending.qualifying_repositories([candidate], "test")
        self.assertEqual((accepted, paths), ([], {}))

    def test_dedicated_cve_with_related_references_keeps_its_homepage_row(self) -> None:
        candidate = repo(f"researcher/{CVE}", stamp(1), stars=900)
        content = {"readmeMd": {"text": f"PoC for {CVE}. Related: " + " ".join(
            f"CVE-{year}-1234" for year in range(2019, 2025))},
            "root": {"entries": [{"name": "exploit.py", "type": "blob"}]}}
        with patch.object(trending, "graphql", return_value={"r0": content}):
            accepted, _ = trending.qualifying_repositories([candidate], "test")
        self.assertEqual([row["cve"] for row in accepted], [CVE])

    def test_collection_can_publish_a_reviewed_artifact_without_shared_stars(self) -> None:
        from source_artifacts import ArtifactEvidence
        candidate = repo("researcher/mixed-pocs", stamp(1), stars=900)
        artifact = ArtifactEvidence(CVE, candidate["full_name"], "specific/reproduce.py",
                                    "a" * 40, "b" * 64, "test-review")
        content = {"readmeMd": {"text": f"PoCs for {CVE}. " + " ".join(
            f"CVE-{year}-1234" for year in range(2019, 2025))},
            "root": {"entries": [{"name": "specific", "type": "tree"}]}}
        def attach(target, *args, **kwargs):
            target["_source_artifacts"] = (artifact,)
        with patch.object(trending, "graphql", return_value={"r0": content}), \
                patch.object(trending, "attach_source_artifacts", side_effect=attach):
            accepted, paths = trending.qualifying_repositories([candidate], "test")
        self.assertEqual(accepted[0]["cve"], CVE)
        self.assertEqual(accepted[0]["_artifact_url"], artifact.url)
        self.assertEqual(paths[candidate["full_name"]], [artifact.path])

    def test_reviewed_link_dates_only_its_published_file(self) -> None:
        from source_artifacts import ArtifactEvidence
        name = "researcher/mixed-pocs"
        candidate = repo(name, stamp(1), stars=900)
        older = ArtifactEvidence(CVE, name, "older/exploit.py", "a" * 40, "b" * 64, "older")
        newer = ArtifactEvidence(CVE, name, "newer/exploit.py", "d" * 40, "c" * 64, "newer")
        content = {"readmeMd": {"text": f"PoC for {CVE}"},
                   "root": {"entries": [{"name": "older", "type": "tree"},
                                        {"name": "newer", "type": "tree"}]},
                   "defaultBranchRef": {"target": {"oid": "a" * 40}}}

        def attach(target, *args, **kwargs):
            target["_source_artifacts"] = (older, newer)

        with patch.object(trending, "graphql", return_value={"r0": content}), \
                patch.object(trending, "attach_source_artifacts", side_effect=attach), \
                patch.object(build_site, "dedupe_source_links", return_value=[newer.url]):
            accepted, paths = trending.qualifying_repositories([candidate], "test")
        self.assertEqual(accepted[0]["_artifact_url"], newer.url)
        self.assertEqual(accepted[0]["revision"], newer.revision)
        self.assertCountEqual(paths[name], [older.path, newer.path])
        self.assertEqual(paths[(name, CVE, newer.url)], [newer.path])

        ledger = trending.releases.Ledger()

        def evidence(row, selected, headers, **kwargs):
            self.assertEqual(row["revision"], newer.revision)
            self.assertEqual((selected, kwargs["artifact_path"]), ([newer.path], newer.path))
            return {"commit": stamp(0.5), "commit_verified": True,
                    "history_version": trending.releases.HISTORY_VERSION}

        with patch.object(trending.releases, "current_repository_evidence", side_effect=evidence), \
                patch.object(trending, "HISTORY_REMAINING", 1):
            trending.release_dates(accepted, "test", paths, ledger)
        self.assertEqual(ledger[trending.releases.key(CVE, newer.url)]["released"], stamp(0.5))

    def test_landed_readme_cve_follows_artifact_then_first_mention(self) -> None:
        candidate = repo("researcher/widget-poc", stamp(1), stars=100)
        for path, expected in [("poc.py", CVE), ("CVE-2025-9999.py", "CVE-2025-9999")]:
            content = {"readmeMd": {"text": f"PoCs for {CVE}. Related CVE-2025-9999."},
                       "root": {"entries": [{"name": path, "type": "blob"}]}}
            with patch.object(trending, "graphql", return_value={"r0": content}):
                accepted, _ = trending.qualifying_repositories([dict(candidate)], "test")
            self.assertEqual(accepted[0]["cve"], expected)

    def test_cve_identity_never_truncates_long_or_malformed_numbers(self) -> None:
        self.assertEqual(trending.cve_of({"name": "CVE-2026-12345678"}), "CVE-2026-12345678")
        self.assertEqual(trending.cve_of({"name": "CVE-2026-10961x"}), "")
        self.assertEqual(trending.cve_of({"name": "CVE-2026-01234"}), "")

    def test_readme_noise_cannot_displace_metadata_candidates(self) -> None:
        noise = [repo(f"notes/project-{i}", stamp(1), description="General examples")
                 for i in range(trending.LANDED_LIMIT + 10)]
        real = dict(repo(f"researcher/{CVE}", stamp(1)), pushed_at=stamp(0.5))
        listed, _ = run_landed([*noise, real], {real["name"]: stamp(0.6)})
        self.assertEqual(listed, [real["name"]])

    def test_reviewed_alias_is_searched_without_a_cve_in_its_name(self) -> None:
        row = repo("researcher/widget-alias", stamp(1))
        def search(query, *, include_nonpublic, observer):
            self.assertTrue(include_nonpublic)
            return (1, [row]) if 'user:researcher' in query else (0, [])
        with patch.object(trending, "load_reviews", return_value=[{"cve": CVE, "repository": row["full_name"]}]), \
                patch.object(trending, "search", side_effect=search):
            _, found = trending.search_candidates(f"CVE-{NOW.year}", "stars:>2")
        self.assertEqual(found, [row])


class ReleaseEvidenceTests(unittest.TestCase):
    def test_existing_sibling_date_is_reinspected_for_reviewed_file(self):
        cve = "CVE-2024-1234"
        row = dict(repo(f"owner/{cve}", stamp(50)), revision="a" * 40)
        url = f"https://github.com/owner/{cve}/blob/{row['revision']}/new.py"
        row["_artifact_url"] = url
        ledger = trending.releases.Ledger()
        trending.releases.record(ledger, cve, url,
                                 {"paths": ["old.py", "new.py"], "commit": stamp(20),
                                  "commit_verified": True,
                                  "history_version": trending.releases.HISTORY_VERSION})
        paths = {(row["full_name"], cve, url): ["new.py"]}
        evidence = {"artifact_path": "new.py", "paths": ["new.py"], "commit": stamp(1), "commit_verified": True,
                    "history_version": trending.releases.HISTORY_VERSION}
        with patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect, \
                patch.object(trending, "HISTORY_REMAINING", 1):
            trending.release_dates([row], "test", paths, ledger)
        inspect.assert_called_once()
        self.assertEqual(inspect.call_args.kwargs["artifact_path"], "new.py")
        held = ledger[trending.releases.key(cve, url)]
        self.assertEqual((held["paths"], held["released"]), (["new.py"], stamp(1)))

    def test_deferred_reviewed_file_does_not_keep_a_sibling_release_date(self):
        cve = "CVE-2024-1234"
        row = dict(repo(f"owner/{cve}", stamp(50)), revision="a" * 40)
        url = f"https://github.com/owner/{cve}/blob/{row['revision']}/new.py"
        row["_artifact_url"] = url
        ledger = trending.releases.Ledger()
        trending.releases.record(
            ledger, cve, url,
            {"paths": ["old.py"], "commit": stamp(20), "commit_verified": True,
             "history_version": trending.releases.HISTORY_VERSION},
        )
        paths = {(row["full_name"], cve, url): ["new.py"]}
        with patch.object(trending.releases, "current_repository_evidence") as inspect, \
                patch.object(trending, "HISTORY_REMAINING", 0):
            trending.release_dates([row], "test", paths, ledger)
        inspect.assert_not_called()
        held = ledger[trending.releases.key(cve, url)]
        self.assertEqual((held["released"], held["basis"], held["pending"]),
                         (None, "pending", True))
        self.assertNotIn("paths", held)
        self.assertNotIn("commit", held)

    def test_shared_repository_release_inspection_uses_each_cves_source(self):
        name = "owner/research-collection"
        rows = [dict(repo(name, stamp(1)), cve=cve, revision="a" * 40)
                for cve in ("CVE-2022-0847", "CVE-2024-4577")]
        paths = {name: ["wrong.py"],
                 (name, "CVE-2022-0847"): ["dirtypipe.c"],
                 (name, "CVE-2024-4577"): ["php2shell.py"]}
        ledger = trending.releases.Ledger()
        calls = []

        def inspect(row, selected, headers, **kwargs):
            calls.append((kwargs["cve"], selected))
            return {"created": stamp(1), "checked": stamp(0.1)}

        with patch.object(trending.releases, "current_repository_evidence", side_effect=inspect), \
                patch.object(trending, "HISTORY_REMAINING", 2):
            trending.release_dates(rows, "test", paths, ledger)
        self.assertCountEqual(calls, [("CVE-2022-0847", ["dirtypipe.c"]),
                                      ("CVE-2024-4577", ["php2shell.py"])])

    def test_indexed_tree_dates_files_below_its_directory_scope(self):
        cve, name = "CVE-2026-21250", "researcher/CVE-2026-21250"
        url = f"https://github.com/{name}/tree/main/{cve}"
        row = dict(repo(name, stamp(1)), cve=cve, revision="a" * 40, _artifact_url=url)
        selected = {(name, cve, url): [cve]}
        evidence = {"paths": [f"{cve}/poc.py"], "commit": stamp(1),
                    "commit_verified": True, "history_version": trending.releases.HISTORY_VERSION}
        ledger = trending.releases.Ledger()
        with patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect, \
                patch.object(trending, "HISTORY_REMAINING", 1):
            trending.release_dates([row], "test", selected, ledger)
        self.assertEqual(inspect.call_args.args[1], [cve])
        self.assertIsNone(inspect.call_args.kwargs["artifact_path"])
        self.assertGreaterEqual(inspect.call_args.kwargs["max_requests"], 25)
        self.assertEqual(ledger[trending.releases.key(cve, url)]["released"], stamp(1))

    def test_publication_check_uses_the_real_helper_contract(self):
        rows = [repo("example/CVE-2024-1234", stamp(1))]
        with patch.object(trending, "ensure_cve_entries", autospec=True, return_value=(set(), set())) as ensure:
            self.assertEqual(trending.published_repositories(rows), rows)
        ensure.assert_called_once_with({"CVE-2024-1234"}, dry_run=False)

    def test_existing_rejected_records_are_excluded_before_publication(self):
        import build_site
        rows = [repo("owner/CVE-1999-1056", stamp(1)), repo("owner/CVE-2024-1234", stamp(1))]
        with patch.object(build_site, "load_metadata", return_value={"CVE-1999-1056": {"rejected": True}}), \
                patch.object(trending, "ensure_cve_entries", autospec=True, return_value=(set(), set())) as ensure:
            self.assertEqual(trending.published_repositories(rows), rows[1:])
        ensure.assert_called_once_with({"CVE-2024-1234"}, dry_run=False)

    def test_history_budget_defers_without_inventing_dates_and_resumes_later(self):
        rows = [dict(repo(f"owner/CVE-2024-{number}", stamp(50)), revision="a" * 40) for number in (1234, 1235)]
        paths = {row["full_name"]: ["exploit.py"] for row in rows}
        ledger = trending.releases.Ledger()
        evidence = {"commit": stamp(1), "commit_verified": True, "created": stamp(50),
                    "history_version": trending.releases.HISTORY_VERSION}
        with patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect:
            with patch.object(trending, "HISTORY_REMAINING", 1):
                trending.release_dates(rows, "test", paths, ledger)
            first = ledger[trending.releases.key("CVE-2024-1234", rows[0]["html_url"])]
            pending = ledger[trending.releases.key("CVE-2024-1235", rows[1]["html_url"])]
            self.assertEqual(first["released"], stamp(1))
            self.assertIsNone(pending["released"])
            self.assertNotIn("checked", pending)
            with patch.object(trending, "HISTORY_REMAINING", 1):
                trending.release_dates(rows, "test", paths, ledger)
            self.assertEqual(inspect.call_count, 2)
            self.assertTrue(all(row["released"] == stamp(1) for row in ledger.values()))

    def test_history_that_cannot_finish_within_the_budget_waits_for_the_next_run(self):
        row = dict(repo("owner/CVE-2024-1234", stamp(50)), revision="a" * 40)
        ledger = trending.releases.Ledger()
        with patch.object(trending.releases, "current_repository_evidence") as inspect, \
                patch.multiple(trending, HISTORY_REMAINING=40,
                               DEADLINE=trending.time.monotonic() + trending.HISTORY_SECONDS / 2):
            trending.release_dates([row], "test", {row["full_name"]: ["exploit.py"]}, ledger)
        inspect.assert_not_called()
        held = ledger[trending.releases.key("CVE-2024-1234", row["html_url"])]
        self.assertIsNone(held["released"])
        self.assertNotIn("checked", held)

    def test_qualified_observation_keeps_tombstone_until_publication(self):
        row = dict(repo("owner/CVE-2024-1234", stamp(50)), revision="a" * 40)
        ledger = trending.releases.Ledger()
        original = trending.releases.record(ledger, "CVE-2024-1234", row["html_url"],
                                           {"commit": stamp(1), "commit_verified": True,
                                            "history_version": trending.releases.HISTORY_VERSION})
        original["gone"] = stamp(0.5)
        original["gone_reason"] = "unavailable"
        seen = original["seen"]
        with patch.object(trending.releases, "current_repository_evidence") as inspect:
            trending.release_dates([row], "test", {row["full_name"]: ["exploit.py"]}, ledger)
        inspect.assert_not_called()
        restored = ledger[trending.releases.key("CVE-2024-1234", row["html_url"])]
        self.assertEqual(restored["gone_reason"], "unavailable")
        self.assertIn("gone", restored)
        self.assertEqual((restored["seen"], restored["released"]), (seen, stamp(1)))
        ledger = trending.releases.reconcile(ledger, [("CVE-2024-1234", row["html_url"])])
        published = ledger[trending.releases.key("CVE-2024-1234", row["html_url"])]
        self.assertNotIn("gone", published)
        self.assertEqual((published["seen"], published["released"]), (seen, stamp(1)))

    def test_same_head_failure_cools_down_without_turning_created_into_release(self):
        row = dict(repo("owner/CVE-2024-1234", stamp(1)), revision="a" * 40)
        ledger = trending.releases.Ledger()
        evidence = {"created": stamp(1), "error": "temporary timeout"}
        with patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect, \
                patch.object(trending, "HISTORY_REMAINING", 40):
            trending.release_dates([row], "test", {row["full_name"]: ["exploit.py"]}, ledger)
            trending.release_dates([row], "test", {row["full_name"]: ["exploit.py"]}, ledger)
        self.assertEqual(inspect.call_count, 1)
        held = ledger[trending.releases.key("CVE-2024-1234", row["html_url"])]
        self.assertIsNone(held["released"])
        self.assertEqual(held["basis"], "pending")

    def test_transient_history_503_marks_refresh_incomplete_and_retries(self):
        row = dict(repo("owner/CVE-2024-1234", stamp(1)), revision="a" * 40)
        ledger = trending.releases.Ledger()
        evidence = {"error": "HTTP Error 503: Service Unavailable", "transient": True,
                    "checked": stamp(0.1)}
        with patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect, \
                patch.multiple(trending, HISTORY_REMAINING=40, HISTORY_RETRY_HOURS=4,
                               INCOMPLETE=[], SUMMARY=[]), redirect_stdout(io.StringIO()):
            trending.release_dates([row], "test", {row["full_name"]: ["exploit.py"]}, ledger)
            self.assertEqual(trending.INCOMPLETE, ["CVE-2024 release history"])
            trending.release_dates([row], "test", {row["full_name"]: ["exploit.py"]}, ledger)
            self.assertEqual(inspect.call_count, 2)
        held = ledger[trending.releases.key("CVE-2024-1234", row["html_url"])]
        self.assertEqual((held["released"], held["basis"]), (None, "pending"))
        self.assertNotIn("checked", held)

    def test_pinned_history_403_retry_after_marks_refresh_incomplete_and_retries(self):
        row = dict(repo("owner/CVE-2024-1234", stamp(1)), revision="a" * 40,
                   _pinned_file=True)
        url = row["html_url"] + "/blob/main/exploit.py"
        row["_artifact_url"] = url
        paths = {(row["full_name"], "CVE-2024-1234", url): ["exploit.py"]}
        ledger = trending.releases.Ledger()
        limited = HTTPError("https://api.github.com", 403, "limited", {"Retry-After": "60"}, None)
        try:
            with patch.object(trending.releases, "GitHubHistory") as history, \
                    patch.multiple(trending, HISTORY_REMAINING=40, INCOMPLETE=[], SUMMARY=[]), \
                    redirect_stdout(io.StringIO()):
                history.return_value.qualifying.side_effect = limited
                trending.release_dates([row], "test", paths, ledger)
                self.assertEqual(trending.INCOMPLETE, ["CVE-2024 release history"])
                trending.release_dates([row], "test", paths, ledger)
                self.assertEqual(history.return_value.qualifying.call_count, 2)
            held = ledger[trending.releases.key("CVE-2024-1234", url)]
            self.assertEqual((held["released"], held["basis"]), (None, "pending"))
            self.assertNotIn("checked", held)
        finally:
            limited.close()

    def test_local_history_budget_deferral_cools_down_without_failing_the_refresh(self):
        row = dict(repo("owner/CVE-2024-1234", stamp(1)), revision="a" * 40)
        ledger = trending.releases.Ledger()
        evidence = {"error": "Artifact history inspection budget exhausted", "deferred": True,
                    "checked": stamp(0.1), "head": row["revision"]}
        with patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect, \
                patch.multiple(trending, HISTORY_REMAINING=40, HISTORY_RETRY_HOURS=4,
                               INCOMPLETE=[], SUMMARY=[]):
            trending.release_dates([row], "test", {row["full_name"]: ["exploit.py"]}, ledger)
            trending.release_dates([row], "test", {row["full_name"]: ["exploit.py"]}, ledger)
            self.assertEqual(trending.INCOMPLETE, [])
        inspect.assert_called_once()
        held = ledger[trending.releases.key("CVE-2024-1234", row["html_url"])]
        self.assertEqual((held["released"], held["basis"], held["checked"]),
                         (None, "pending", evidence["checked"]))

    def test_twelve_qualifying_files_can_complete_their_initial_history_read(self):
        row = dict(repo("owner/CVE-2024-1234", stamp(1)), revision="a" * 40)
        paths = [f"exploit_{index}.py" for index in range(12)]
        ledger = trending.releases.Ledger()

        def inspect(candidate, selected, _headers, **options):
            self.assertEqual(selected, paths)
            # One tree, twelve blobs and twelve path histories need 25 reads.
            self.assertGreaterEqual(options["max_requests"], 25)
            return {"commit": stamp(1), "sha": "b" * 40, "commit_verified": True,
                    "history_version": trending.releases.HISTORY_VERSION,
                    "history_paths": paths, "history_blobs": {path: "c" * 40 for path in paths},
                    "paths": paths}

        with patch.object(trending.releases, "current_repository_evidence", side_effect=inspect), \
                patch.multiple(trending, HISTORY_REMAINING=40, HISTORY_RETRY_HOURS=4,
                               INCOMPLETE=[], SUMMARY=[]):
            trending.release_dates([row], "test", {row["full_name"]: paths}, ledger)
        self.assertEqual(ledger[trending.releases.key("CVE-2024-1234", row["html_url"])]["released"],
                         stamp(1))

    def test_failed_old_method_refresh_cools_down_without_discarding_valid_date(self):
        row = dict(repo("owner/CVE-2024-1234", stamp(50)), revision="a" * 40)
        paths = {row["full_name"]: ["exploit.py"]}
        ledger = trending.releases.Ledger()
        original = trending.releases.record(ledger, "CVE-2024-1234", row["html_url"],
                    {"commit": stamp(20), "commit_verified": True,
                     "history_version": trending.releases.HISTORY_VERSION - 1})
        identity = trending.releases.key("CVE-2024-1234", row["html_url"])
        provenance = original["seen"], original["released"], original["basis"]
        with patch.object(trending.releases, "current_repository_evidence", return_value={"error": "timeout"}) as inspect, \
                patch.multiple(trending, HISTORY_REMAINING=40, HISTORY_RETRY_HOURS=4):
            trending.release_dates([row], "test", paths, ledger)
            ledger[identity]["checked"] = stamp(1 / 24)
            trending.release_dates([row], "test", paths, ledger)
            self.assertEqual(inspect.call_count, 1)
            self.assertEqual(ledger[identity]["checked"], stamp(1 / 24))
            with patch.object(trending, "HISTORY_RETRY_HOURS", 0):
                trending.release_dates([row], "test", paths, ledger)
            self.assertEqual(inspect.call_count, 2)
            row["revision"] = "b" * 40
            trending.release_dates([row], "test", paths, ledger)
            self.assertEqual(inspect.call_count, 3)
            ledger[identity]["checked"] = stamp(1)
            trending.release_dates([row], "test", paths, ledger)
            self.assertEqual(inspect.call_count, 4)
        held = ledger[identity]
        self.assertEqual((held["seen"], held["released"], held["basis"]), provenance)
        self.assertEqual(held["history_version"], trending.releases.HISTORY_VERSION - 1)

    def test_reused_or_deferred_history_does_not_record_an_attempt(self):
        for method, budget in ((trending.releases.HISTORY_VERSION, 40), (trending.releases.HISTORY_VERSION - 1, 0)):
            with self.subTest(method=method, budget=budget):
                row = dict(repo("owner/CVE-2024-1234", stamp(50)), revision="b" * 40)
                ledger = trending.releases.Ledger()
                trending.releases.record(ledger, "CVE-2024-1234", row["html_url"],
                            {"commit": stamp(20), "commit_verified": True, "history_version": method,
                             "checked": stamp(1), "head": "a" * 40})
                with patch.object(trending.releases, "current_repository_evidence") as inspect, \
                        patch.object(trending, "HISTORY_REMAINING", budget):
                    trending.release_dates([row], "test", {row["full_name"]: ["exploit.py"]}, ledger)
                inspect.assert_not_called()
                held = ledger[trending.releases.key("CVE-2024-1234", row["html_url"])]
                self.assertEqual((held["checked"], held["head"]), (stamp(1), "a" * 40))
                self.assertEqual(held["released"], stamp(20))

    def test_recreated_repository_bypasses_cached_date_and_resets_on_deferred_or_failed_history(self):
        current = dict(repo("owner/CVE-2024-1234", stamp(1)), id=13, revision="b" * 40)
        paths = {current["full_name"]: ["exploit.py"]}
        identity = trending.releases.key("CVE-2024-1234", current["html_url"])

        def old_ledger():
            ledger = trending.releases.Ledger()
            trending.releases.record(ledger, "CVE-2024-1234", current["html_url"],
                {"repo": 12, "created": stamp(3), "commit": stamp(2), "commit_verified": True,
                 "history_version": trending.releases.HISTORY_VERSION, "paths": ["old.py"],
                 "blobs": ["a" * 40], "head": "b" * 40, "checked": stamp(0.1)})
            return ledger

        for budget, result in ((0, None), (1, {"error": "GitHub history failed"})):
            with self.subTest(budget=budget):
                ledger = old_ledger()
                with patch.object(trending.releases, "current_repository_evidence", return_value=result) as inspect, \
                        patch.multiple(trending, HISTORY_REMAINING=budget, HISTORY_RETRY_HOURS=4):
                    trending.release_dates([current], "test", paths, ledger)
                self.assertEqual(inspect.call_count, int(budget > 0))
                held = ledger[identity]
                self.assertEqual((held["repo"], held["released"], held["basis"]), (13, None, "pending"))
                self.assertEqual(held["created"], current["created_at"])
                self.assertNotIn("blobs", held)
                self.assertNotIn("commit", held)
                if budget == 0:
                    self.assertNotIn("checked", held)

        ledger = old_ledger()
        evidence = {"commit": stamp(0.5), "sha": "c" * 40, "commit_verified": True,
                    "history_version": trending.releases.HISTORY_VERSION, "paths": ["new.py"],
                    "blobs": ["d" * 40]}
        with patch.object(trending.releases, "current_repository_evidence", return_value=evidence) as inspect, \
                patch.multiple(trending, HISTORY_REMAINING=1, HISTORY_RETRY_HOURS=4):
            trending.release_dates([current], "test", paths, ledger)
        inspect.assert_called_once()
        held = ledger[identity]
        self.assertEqual((held["repo"], held["released"], held["blobs"]),
                         (13, stamp(0.5), ["d" * 40]))

    def test_unknown_current_repository_id_keeps_verified_release(self):
        current = dict(repo("owner/CVE-2024-1234", stamp(1)), revision="b" * 40)
        ledger = trending.releases.Ledger()
        original = trending.releases.record(ledger, "CVE-2024-1234", current["html_url"],
            {"repo": 12, "commit": stamp(2), "commit_verified": True,
             "history_version": trending.releases.HISTORY_VERSION, "blobs": ["a" * 40]})
        with patch.object(trending.releases, "current_repository_evidence") as inspect:
            trending.release_dates([current], "test", {current["full_name"]: ["exploit.py"]}, ledger)
        inspect.assert_not_called()
        held = ledger[trending.releases.key("CVE-2024-1234", current["html_url"])]
        self.assertEqual((held["repo"], held["released"], held["blobs"]),
                         (12, original["released"], ["a" * 40]))


class MainTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(trending, "remember_repository_metadata")
        self.remember = patcher.start()
        self.addCleanup(patcher.stop)
        pending = patch.object(trending, "unverified_index_candidates", return_value=[])
        pending.start()
        self.addCleanup(pending.stop)
        self.real_reconcile = trending.releases.reconcile
        self.real_final_publication_pairs = trending.final_publication_pairs
        corpus = patch.object(trending, "corpus_publication_pairs", return_value=set())
        self.corpus_publication_pairs = corpus.start()
        self.addCleanup(corpus.stop)
        publication = patch.object(trending, "final_publication_pairs", return_value=[])
        self.final_publication_pairs = publication.start()
        self.addCleanup(publication.stop)
        self.enterContext(patch("build_pages.previous_page_state", return_value={CVE: ["", ""]}))
        self.enterContext(patch("archive_pocs.load_records", return_value={}))
        reconcile = patch.object(trending.releases, "reconcile", side_effect=lambda ledger, pairs: ledger)
        self.reconcile = reconcile.start()
        self.addCleanup(reconcile.stop)

    def test_reviewed_payload_link_and_stars_match_in_readme_and_feed(self):
        row = repo(f"example/{CVE}", stamp(0.3), stars=500)
        payload = row["html_url"] + "/blob/" + "a" * 40 + "/poc/exploit.py"
        row.update(_artifact_url=payload, _released=stamp(0.3), _basis="commit")
        with tempfile.TemporaryDirectory() as tmp:
            readme, output = Path(tmp, "README.md"), Path(tmp, "trending.json")
            with patch.multiple(
                trending, README=str(readme), TRENDING=str(output), YEARS=1,
                figures=lambda: {"total_cves": 2, "with_pocs": 2, "kev": 1},
                known_exploited=lambda: set(),
                just_landed=lambda token, ledger, **kwargs: [dict(row)],
                search_year=lambda year, since: (1, [dict(row)]),
                qualifying_repositories=lambda rows, token: (rows, {}),
                published_repositories=lambda rows: rows,
                release_dates=released, code_pushed=shipped,
                ledger_landed=lambda ledger, rows: rows,
            ), patch.multiple(trending.releases, load_ledger=lambda: {}, save_ledger=lambda ledger: None), redirect_stdout(io.StringIO()):
                self.assertEqual(trending.main(), 0)
            text = readme.read_text()
            items = json.loads(output.read_text())
        self.assertEqual(text.count(f"]({payload})"), 2)
        self.assertNotIn(f"]({row['html_url']})", text)
        self.assertIn("500\u2b50", text)
        self.assertIn("## Just landed\n\n| CVE | PoC | Description | Stars | Released |\n| --- |", text)
        # Only a page that is on the site gets a link.
        self.assertEqual(text.count(f"| [{CVE}](https://pocindex.io/{CVE}) |"), 2)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["url"], payload)
        self.assertEqual(items[0]["stars"], 500)
        self.assertEqual(items[0]["about"], "Proof of concept")
        self.remember.assert_called_once()
        self.assertTrue(items[0]["artifact"] and items[0]["landed"] and items[0]["trending"])

    def test_a_row_tells_the_repositorys_own_words_from_the_cves(self):
        cases = ((f"Working exploit for {CVE}", f"Working exploit for {CVE}", f"Working exploit for {CVE}"),
                 (CVE, "The CVE's own summary", ""), ("TODO", "The CVE's own summary", ""), (None, "The CVE's own summary", ""),
                 (f"{CVE} | TODO", "The CVE's own summary", ""))
        for described, desc, about in cases:
            row = {"description": described}
            with self.subTest(described=described), \
                    patch.object(trending, "nvd_description", return_value="The CVE's own summary"):
                self.assertEqual((trending.repository_summary(row, CVE), trending.own_words(row)), (desc, about))
        # Nothing better is known: the README keeps what there is, the site leaves it out.
        with patch.object(trending, "nvd_description", return_value=""):
            self.assertEqual((trending.repository_summary({"description": "TODO"}, CVE), trending.own_words({"description": "TODO"})),
                             ("TODO", ""))

    def test_count_refresh_rewrites_the_readme_head_as_a_full_run_draws_it(self):
        counts = {"total_cves": 179763, "with_pocs": 88513, "kev": 1340}
        with tempfile.TemporaryDirectory() as directory:
            readme = Path(directory, "README.md")
            with patch.multiple(trending, README=str(readme), figures=lambda: counts):
                current = "\n".join(trending.header("202612221055", "22 Dec 2026 10:55 UTC"))
                # The head as the last corpus change left it, artwork and colours included.
                stale = current.replace("v=2-179763-88513-1340", "v=179000-88000-1300").replace("88%2C513", "88%2C000")
                self.assertNotEqual(stale, current)
                readme.write_text(stale, encoding="utf-8")
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(trending.refresh_count_header(), 0)
                self.assertEqual(readme.read_text(encoding="utf-8"), current)

    def test_ledger_only_rows_carry_cached_zero_and_artifact_stars_into_readme_and_feed(self):
        root = 'https://github.com/owner/new'
        artifact = 'https://github.com/owner/lab/blob/main/poc.py'
        entries = [{'cve': CVE, 'desc': 'Research demonstration', 'poc': [root, artifact]}]
        ledger = {}
        for url in (root, artifact):
            trending.releases.record(ledger, CVE, url, {'commit': stamp(0.1), 'commit_verified': True},
                                     observed_at=stamp(0), import_mode=True)
        with tempfile.TemporaryDirectory() as directory:
            readme, output, cache = [Path(directory, name) for name in ('README.md', 'trending.json', 'repo_meta.json')]
            cache.write_text(json.dumps({'owner/new': [0, '2026-10-21'], 'owner/lab': [145, '2026-10-21']}))
            with patch.multiple(trending, README=str(readme), TRENDING=str(output), YEARS=1,
                                figures=lambda: {'total_cves': 2, 'with_pocs': 1, 'kev': 1},
                                known_exploited=lambda: set(), just_landed=lambda *args, **kwargs: [],
                                search_year=lambda *args: (0, [])), \
                    patch.multiple(build_site, REPO_META=cache, build_cve_list=lambda blocked: (entries, 1)), \
                    patch.multiple(trending.releases, load_ledger=lambda: ledger, save_ledger=lambda ledger: None), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(trending.main(), 0)
            self.assertEqual({row['url']: row['stars'] for row in json.loads(output.read_text())},
                             {root: 0, artifact: 145})
            self.assertIn('| 0\u2b50 |', readme.read_text())
            self.assertIn('| 145\u2b50 |', readme.read_text())

    def test_new_trending_repository_is_in_both_sections_and_written_once(self) -> None:
        both = repo(f"MarcusProgram/{CVE}", stamp(0.3), stars=5)
        older = repo(f"example/CVE-{NOW.year}-1000-poc", stamp(300), stars=40)
        fresh = repo("example/CVE-2019-0708-poc", stamp(1))
        with tempfile.TemporaryDirectory() as tmp:
            readme, output = Path(tmp, "README.md"), Path(tmp, "trending.json")
            with patch.multiple(
                trending,
                README=str(readme),
                TRENDING=str(output),
                figures=lambda: {"total_cves": 3, "with_pocs": 2, "kev": 1},
                known_exploited=lambda: {CVE},
                search_year=lambda year, since: (2, [dict(both), dict(older)]) if year == NOW.year else (0, []),
                search=finds([dict(fresh), dict(both), dict(older)]),
                graphql=gate,
                code_pushed=shipped,
                release_dates=released,
                published_repositories=lambda rows: rows,
                ledger_landed=lambda ledger, rows: rows,
            ), patch.multiple(trending.releases, load_ledger=lambda: {}, save_ledger=lambda ledger: None), redirect_stdout(io.StringIO()) as log:
                self.assertEqual(trending.main(), 0)
            text = readme.read_text(encoding="utf-8")
            items = json.loads(output.read_text(encoding="utf-8"))

        landed, trend = text.split("## Just landed", 1)[1].split(f"## Trending in {NOW.year}", 1)
        self.assertIn(f"]({both['html_url']})", landed)
        self.assertIn(f"]({both['html_url']})", trend)
        self.assertNotIn(older["html_url"], landed)
        self.assertCountEqual(
            [(item["url"], item.get("landed", False), item["kev"]) for item in items],
            [
                (both["html_url"], True, True),
                (older["html_url"], False, False),
                (fresh["html_url"], True, False),
            ],
        )
        self.assertIn("(3 repositories, 1 known-exploited)", log.getvalue())

    def previous_row(self, year: int, name: str, **changes) -> dict:
        cve = f"CVE-{year}-4242"
        return {"year": year, "stars": 70, "name": name, "url": f"https://github.com/example/{name}",
                "artifact": False, "shared_repository": False, "source": "github.com", "desc": "Exploit",
                "pushed": stamp(2), "released": stamp(30), "basis": "commit", "score": 1.0, "trending": True,
                "created": stamp(30), "cve": cve, "kev": False, **changes}

    def test_year_github_cannot_answer_keeps_last_runs_rows_and_is_reported(self) -> None:
        fresh = repo(f"example/{CVE}", stamp(0.3), stars=50)
        kept = self.previous_row(NOW.year - 1, "kept-poc", landed=True)
        replaced = self.previous_row(NOW.year, "replaced-poc")

        def search_year(year: int, since: str) -> tuple[int, list[dict]]:
            if year == NOW.year:
                return 1, [dict(fresh)]
            raise RuntimeError("GitHub returned incomplete results")

        with tempfile.TemporaryDirectory() as tmp:
            readme, output, summary = Path(tmp, "README.md"), Path(tmp, "trending.json"), Path(tmp, "summary.md")
            output.write_text(json.dumps([kept, replaced]))
            with patch.multiple(
                trending, README=str(readme), TRENDING=str(output), YEARS=2,
                figures=lambda: {"total_cves": 2, "with_pocs": 2, "kev": 1},
                known_exploited=lambda: {kept["cve"]},
                just_landed=lambda token, ledger, **kwargs: [],
                search_year=search_year,
                qualifying_repositories=lambda rows, token: (rows, {}),
                published_repositories=lambda rows: rows,
                release_dates=released, code_pushed=shipped,
                ledger_landed=lambda ledger, rows: rows,
            ), patch.multiple(trending.releases, load_ledger=lambda: {}, save_ledger=lambda ledger: None), \
                    patch.dict(trending.os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}), \
                    redirect_stdout(io.StringIO()) as log, redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(trending.main(), trending.PARTIAL_EXIT)
            text = readme.read_text(encoding="utf-8")
            items = {item["url"]: item for item in json.loads(output.read_text(encoding="utf-8"))}
            report = summary.read_text(encoding="utf-8")
        self.assertIn(f"## Trending in {NOW.year - 1}", text)
        self.assertIn(f"]({kept['url']})", text)
        self.assertIn(f"]({fresh['html_url']})", text)
        self.assertNotIn(replaced["url"], text)
        self.assertEqual(set(items), {kept["url"], fresh["html_url"]})
        self.assertNotIn("landed", items[kept["url"]])
        self.assertTrue(items[kept["url"]]["kev"])
        self.assertIn("RuntimeError: GitHub returned incomplete results", errors.getvalue())
        self.assertIn(f"CVE-{NOW.year - 1} incomplete: RuntimeError", log.getvalue())
        self.assertIn("### Trending refresh incomplete", report)
        self.assertIn(f"- CVE-{NOW.year}: 1 pushed since", report)
        self.assertIn(f"- CVE-{NOW.year - 1} incomplete", report)

    def test_carried_rows_drop_permanent_exclusions_and_withdrawn_sources(self) -> None:
        year = 2024
        kept = self.previous_row(year, "kept-poc")
        excluded = self.previous_row(
            year, "firetv-clean-root", cve="CVE-2024-43499",
            url="https://github.com/saisarathbb/firetv-clean-root",
        )
        withdrawn = self.previous_row(
            year, "withdrawn-poc", cve="CVE-2024-4243",
            url="https://github.com/example/withdrawn-poc",
        )
        ledger = {
            trending.releases.key(withdrawn["cve"], withdrawn["url"]): {
                "cve": withdrawn["cve"], "url": withdrawn["url"], "gone": stamp(0.1),
            },
        }
        rows = trending.carried_rows([excluded, withdrawn, kept], year, set(), ledger)
        self.assertEqual([row["url"] for row in rows], [kept["url"]])

    def test_carried_rows_drop_removed_corpus_links_but_keep_homepage_only_rows(self) -> None:
        year = 2024
        public = self.previous_row(year, "public-poc")
        removed = self.previous_row(year, "removed-poc")
        homepage = self.previous_row(year, "homepage-only-poc")
        ledger = {}
        for item in (public, removed):
            identity = trending.releases.key(item["cve"], item["url"])
            ledger[identity] = {"cve": item["cve"], "url": item["url"], "field": "poc"}
        ledger[trending.releases.key(public["cve"], public["url"])]["gone"] = stamp(1)
        rows = trending.carried_rows(
            [removed, homepage, public], year, set(), ledger,
            {(public["cve"], public["url"])},
        )
        self.assertEqual({row["url"] for row in rows}, {public["url"], homepage["url"]})

    def test_search_does_not_reactivate_removed_corpus_links(self) -> None:
        current = repo(f"example/{CVE}-current", stamp(1))
        removed = repo(f"example/{CVE}-removed", stamp(1))
        homepage = repo(f"example/{CVE}-homepage", stamp(1))
        ledger = {}
        for candidate in (current, removed):
            identity = trending.releases.key(CVE, candidate["html_url"])
            ledger[identity] = {"cve": CVE, "url": candidate["html_url"], "field": "poc"}
        eligible = trending.publication_candidates(
            [removed, homepage, current], ledger, {(CVE, current["html_url"])},
        )
        self.assertEqual([candidate["html_url"] for candidate in eligible],
                         [homepage["html_url"], current["html_url"]])

    def test_final_publication_reconciliation_restores_and_withdraws_ledger_rows(self) -> None:
        public = f"https://github.com/example/{CVE}-public"
        removed = f"https://github.com/example/{CVE}-removed"
        fresh = repo(f"example/{CVE}-fresh", stamp(0.3))
        fresh.update(cve=CVE, _released=stamp(0.3), _basis="seen")
        ledger = trending.releases.Ledger()
        for url in (public, removed, fresh["html_url"]):
            trending.releases.record(ledger, CVE, url, observed_at=stamp(2))
        ledger[trending.releases.key(CVE, public)]["gone"] = stamp(1)
        ledger[trending.releases.key(CVE, public)]["gone_reason"] = "withdrawn"
        self.corpus_publication_pairs.return_value = {(CVE, public)}
        self.final_publication_pairs.side_effect = self.real_final_publication_pairs
        self.reconcile.side_effect = self.real_reconcile
        seen = {}

        def landed(current, candidates):
            seen.update(current)
            return []

        with tempfile.TemporaryDirectory() as tmp:
            readme, output = Path(tmp, "README.md"), Path(tmp, "trending.json")
            with patch.multiple(
                trending, README=str(readme), TRENDING=str(output), YEARS=0,
                figures=lambda: {"total_cves": 1, "with_pocs": 1, "kev": 1},
                known_exploited=lambda: set(), github_token=lambda: "",
                just_landed=lambda token, current, **kwargs: [fresh], ledger_landed=landed,
            ), patch.multiple(
                trending.releases, load_ledger=lambda: ledger, save_ledger=lambda current: seen.update(current),
            ), redirect_stdout(io.StringIO()):
                self.assertEqual(trending.main(), 0)

        self.assertCountEqual(
            self.reconcile.call_args.args[1],
            [(CVE, public), (CVE, fresh["html_url"])],
        )
        self.assertNotIn("gone", seen[trending.releases.key(CVE, public)])
        self.assertNotIn("gone", seen[trending.releases.key(CVE, fresh["html_url"])])
        self.assertEqual(seen[trending.releases.key(CVE, removed)]["gone_reason"], "withdrawn")

    def test_spent_budget_publishes_last_runs_rows_without_calling_github(self) -> None:
        kept = self.previous_row(NOW.year, "kept-poc")
        with tempfile.TemporaryDirectory() as tmp:
            readme, output = Path(tmp, "README.md"), Path(tmp, "trending.json")
            output.write_text(json.dumps([kept]))
            with patch.multiple(
                trending, README=str(readme), TRENDING=str(output), YEARS=1, FINISH_SECONDS=60, DEADLINE=None,
                figures=lambda: {"total_cves": 2, "with_pocs": 1, "kev": 1},
                known_exploited=lambda: set(), load_reviews=lambda: [],
                ledger_landed=lambda ledger, rows: rows,
            ), patch.multiple(trending.releases, load_ledger=lambda: {}, save_ledger=lambda ledger: None), \
                    patch.object(trending.request, "urlopen") as fetch, redirect_stdout(io.StringIO()) as log:
                self.assertEqual(trending.main(budget=60), trending.PARTIAL_EXIT)
            text = readme.read_text(encoding="utf-8")
            items = json.loads(output.read_text(encoding="utf-8"))
        fetch.assert_not_called()
        self.assertIn(f"]({kept['url']})", text)
        self.assertEqual([item["url"] for item in items], [kept["url"]])
        self.assertIn("just landed incomplete: OutOfTime", log.getvalue())
        self.assertIn(f"CVE-{NOW.year} incomplete: OutOfTime", log.getvalue())
        self.assertIn("incomplete: just landed, CVE-", log.getvalue())

    def test_every_ingested_collection_is_credited(self) -> None:
        for source in (*sync_collections.SOURCES, *sync_collections.TREE_SOURCES):
            self.assertIn(f"](https://github.com/{source[1]})", trending.FOOTER)

    def test_cve_summary_is_cleaned_like_repository_text(self) -> None:
        with patch.object(trending, "nvd_description", return_value="Path traversal \N{EM DASH} remote | unauthenticated"):
            self.assertEqual(
                trending.repository_summary({"description": CVE}, CVE),
                "Path traversal - remote / unauthenticated",
            )


class ArtifactDateTests(unittest.TestCase):
    def test_readme_ages_use_the_header_timestamp(self):
        at = datetime(2026, 12, 13, 20, 15, tzinfo=timezone.utc)
        item = {'stars': 0, 'name': 'poc', 'url': 'https://github.com/owner/poc', 'desc': ''}
        self.assertIn('| 39m ago |', trending.table_row(item, '2026-12-13T19:35:32Z', set(), at=at))
        self.assertIn('| 1h ago |', trending.table_row(item, '2026-12-13T19:08:57Z', set(), at=at))

    def test_readme_links_a_cve_once_its_page_is_on_the_site(self):
        item = {'cve': CVE, 'kev': True, 'stars': 3, 'name': 'poc', 'url': 'https://github.com/owner/poc', 'desc': 'A | flaw'}
        for live, cell in (({CVE: []}, f'[{CVE}](https://pocindex.io/{CVE})'), ({}, CVE)):
            with patch("build_pages.previous_page_state", return_value=live):
                self.assertEqual(trending.table_row(item, NOW.isoformat(), trending.live_pages(), at=NOW),
                                 f'| {cell} {trending.KEV_MARK} | [poc](https://github.com/owner/poc) | A / flaw | 3\u2b50 | just now |')
        for problem in (OSError("site down"), http.client.IncompleteRead(b"")):
            with patch("build_pages.previous_page_state", side_effect=problem), \
                    patch.object(trending, "SUMMARY", []) as summary, redirect_stdout(io.StringIO()):
                self.assertEqual(trending.live_pages(), set())
                self.assertIn(str(problem), summary[0])

    def test_publisher_dates_do_not_claim_hour_precision_or_crash(self):
        self.assertEqual(trending.time_ago(stamp(3)[:10], at=NOW), "3d ago")
        self.assertEqual(trending.time_ago(NOW.date().isoformat(), at=NOW), "0d ago")

    def test_commit_clock_cannot_postdate_the_repository_push(self) -> None:
        pushed = stamp(0.2)
        payload = {"r0": {
            "pushedAt": pushed,
            "defaultBranchRef": {"target": {
                "p0": {"nodes": [{"committedDate": stamp(-1)}]},
                "p1": {"nodes": [{"committedDate": stamp(1)}]},
            }},
        }}
        with patch.object(trending, "graphql", return_value=payload) as query:
            result = trending.code_pushed(["owner/repo"], "test", {"owner/repo": ["exploit.py", "poc.c"]})
        self.assertEqual(result, {"owner/repo": stamp(1)})
        self.assertIn("pushedAt", query.call_args.args[0])

    def test_future_timestamp_does_not_wrap_into_yesterdays_age(self) -> None:
        self.assertEqual(trending.time_ago(stamp(-0.1)), "just now")


class GraphQLTests(unittest.TestCase):
    def answer(self, payload: dict):
        return lambda req, timeout: io.BytesIO(json.dumps(payload).encode())

    def query(self) -> str:
        return "query { " + " ".join(
            trending.repository_alias(index, name, "name")
            for index, name in enumerate(["owner/missing", "owner/healthy"])
        ) + " }"

    def test_incomplete_body_and_disconnect_retry_the_same_query(self) -> None:
        payload = {"data": {"r0": None, "r1": {"name": "healthy"}}}
        for first in (IncompleteBody(), ResetBody(), http.client.RemoteDisconnected("connection closed")):
            with self.subTest(first=type(first).__name__), \
                    patch.object(trending, "DEADLINE", None), \
                    patch.object(trending.time, "sleep"), \
                    patch.object(trending.request, "urlopen", side_effect=[
                        first, io.BytesIO(json.dumps(payload).encode())]) as fetch:
                self.assertEqual(trending.graphql(self.query(), "test"), payload["data"])
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual(fetch.call_args_list[0].args[0].data,
                             fetch.call_args_list[1].args[0].data)

    def test_incomplete_body_exhaustion_and_budget_remain_failures(self) -> None:
        with patch.object(trending, "DEADLINE", None), patch.object(trending.time, "sleep"), \
                patch.object(trending.request, "urlopen", side_effect=lambda *_args, **_kwargs: IncompleteBody()) as fetch:
            with self.assertRaises(http.client.IncompleteRead) as caught:
                trending.graphql(self.query(), "test")
        self.assertEqual((caught.exception.partial, caught.exception.expected), (b"", 504104))
        self.assertEqual(fetch.call_count, 3)

        with patch.object(trending.time, "monotonic", return_value=100), \
                patch.object(trending, "DEADLINE", 103), \
                patch.object(trending.request, "urlopen", return_value=IncompleteBody()) as fetch:
            with self.assertRaisesRegex(trending.OutOfTime, "a GitHub GraphQL retry needs a 4s wait"):
                trending.graphql(self.query(), "test")
        fetch.assert_called_once()

    def test_malformed_status_and_permanent_http_error_are_not_retried(self) -> None:
        for problem in (http.client.BadStatusLine("garbage"),
                        HTTPError(trending.GRAPHQL_URL, 422, "invalid", {}, None)):
            with self.subTest(problem=type(problem).__name__), patch.object(trending, "DEADLINE", None), \
                    patch.object(trending.request, "urlopen", side_effect=problem) as fetch:
                with self.assertRaises(type(problem)):
                    trending.graphql(self.query(), "test")
            fetch.assert_called_once()

    def test_partial_operational_failures_retry_then_abort(self) -> None:
        for error in (
            {"type": "INTERNAL", "path": ["r0"]},
            {"type": "RATE_LIMITED", "path": ["r0"]},
            {"type": "NOT_FOUND", "path": ["r0", "root"]},
        ):
            payload = {"data": {"r0": None, "r1": {"name": "healthy"}}, "errors": [error]}
            with self.subTest(error=error), patch.object(trending.time, "sleep"), patch.object(
                trending.request, "urlopen", side_effect=self.answer(payload)
            ) as fetch:
                with self.assertRaises(RuntimeError):
                    trending.graphql(self.query(), "test")
                self.assertEqual(fetch.call_count, 3)

    def test_missing_alias_is_not_a_deleted_repository(self) -> None:
        with patch.object(trending.time, "sleep"), patch.object(
            trending.request, "urlopen", side_effect=self.answer({"data": {"r1": {"name": "healthy"}}})
        ) as fetch:
            with self.assertRaises(RuntimeError):
                trending.graphql(self.query(), "test")
            self.assertEqual(fetch.call_count, 3)

    def test_failed_query_is_not_read_as_repositories_without_code(self) -> None:
        limited = {"errors": [{"type": "RATE_LIMITED", "message": "API rate limit exceeded"}]}
        with patch.object(trending.time, "sleep"), patch.object(trending.request, "urlopen", self.answer(limited)):
            with self.assertRaisesRegex(RuntimeError, "rate limit"):
                trending.code_pushed(["owner/repo"], "test", {"owner/repo": ["exploit.py"]})

    def test_spent_budget_starts_no_query(self) -> None:
        with patch.object(trending, "DEADLINE", trending.time.monotonic() - 1), \
                patch.object(trending.request, "urlopen") as fetch:
            with self.assertRaises(trending.OutOfTime):
                trending.graphql(self.query(), "test")
        fetch.assert_not_called()

    def test_deleted_repository_leaves_only_that_one_out(self) -> None:
        kept = {"pushedAt": stamp(1), "defaultBranchRef": {"target": {"p0": {"nodes": []}}}}
        payload = {
            "data": {"r0": None, "r1": kept},
            "errors": [
                {"type": "NOT_FOUND", "path": ["r0"], "message": "Could not resolve to a Repository"},
            ],
        }
        with patch.object(trending.request, "urlopen", self.answer(payload)):
            self.assertEqual(trending.graphql(self.query(), "test"), {"r0": None, "r1": kept})


class SearchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sleep = self.enterContext(patch.object(trending.time, "sleep"))
        self.enterContext(patch.object(trending, "SEARCH_NOT_BEFORE", 0.0))

    def replies(self, *payloads: dict) -> tuple[list[str], object]:
        urls: list[str] = []
        queue = iter(payloads)

        def urlopen(req, timeout):
            urls.append(req.full_url)
            return io.BytesIO(json.dumps(next(queue)).encode())

        return urls, urlopen

    @staticmethod
    def answers(*searches: list[dict]):
        """Stand in for search: one answer after the other, each row reported as it is read."""
        queue = iter(searches)

        def search(_query, *, observer, **_kwargs):
            rows = next(queue)
            for row in rows:
                observer(row)
            return len(rows), rows

        return search

    def test_incomplete_body_and_disconnect_retry_the_same_page(self) -> None:
        first_page = {"total_count": 101, "incomplete_results": False,
                      "items": [{"full_name": f"owner/reproducer-{index}"} for index in range(100)]}
        last_page = {"total_count": 101, "incomplete_results": False,
                     "items": [{"full_name": "owner/reproducer-100"}]}
        for first in (IncompleteBody(), ResetBody(), http.client.RemoteDisconnected("connection closed")):
            with self.subTest(first=type(first).__name__), \
                    patch.object(trending, "DEADLINE", None), \
                    patch.object(trending, "github_token", return_value="test"), \
                    patch.object(trending.request, "urlopen", side_effect=[
                        io.BytesIO(json.dumps(first_page).encode()), first,
                        io.BytesIO(json.dumps(last_page).encode())]) as fetch:
                self.assertEqual(trending.search("CVE in:name", limit=200),
                                 (101, first_page["items"] + last_page["items"]))
            self.assertEqual([parse_qs(urlparse(call.args[0].full_url).query)["page"][0]
                              for call in fetch.call_args_list], ["1", "2", "2"])
            self.assertEqual(fetch.call_args_list[1].args[0].full_url,
                             fetch.call_args_list[2].args[0].full_url)

    def test_incomplete_body_exhaustion_and_budget_remain_failures(self) -> None:
        with patch.object(trending, "DEADLINE", None), \
                patch.object(trending, "github_token", return_value="test"), \
                patch.object(trending.request, "urlopen", side_effect=lambda *_args, **_kwargs: IncompleteBody()) as fetch:
            with self.assertRaises(http.client.IncompleteRead) as caught:
                trending.search("CVE in:name")
        self.assertEqual((caught.exception.partial, caught.exception.expected), (b"", 504104))
        self.assertEqual(fetch.call_count, 3)

        with patch.object(trending.time, "monotonic", return_value=100), \
                patch.object(trending, "DEADLINE", 103), \
                patch.object(trending, "SEARCH_NOT_BEFORE", 0.0), \
                patch.object(trending, "github_token", return_value="test"), \
                patch.object(trending.request, "urlopen", return_value=IncompleteBody()) as fetch:
            with self.assertRaisesRegex(trending.OutOfTime, "a GitHub search retry needs a 5s wait"):
                trending.search("CVE in:name")
        fetch.assert_called_once()

    def test_malformed_status_and_permanent_http_error_are_not_retried(self) -> None:
        for problem in (http.client.BadStatusLine("garbage"),
                        HTTPError(trending.SEARCH_URL, 422, "invalid", {}, None)):
            with self.subTest(problem=type(problem).__name__), \
                    patch.object(trending, "DEADLINE", None), \
                    patch.object(trending, "github_token", return_value="test"), \
                    patch.object(trending.request, "urlopen", side_effect=problem) as fetch:
                with self.assertRaises(type(problem)):
                    trending.search("CVE in:name")
            fetch.assert_called_once()

    def test_reads_every_page_in_rest_sort_order(self) -> None:
        urls, urlopen = self.replies(
            {"total_count": 101, "incomplete_results": False,
             "items": [{"full_name": f"a/{n}"} for n in range(100)]},
            {"total_count": 101, "incomplete_results": False, "items": [{"full_name": "a/100"}]},
        )
        with patch.object(trending.request, "urlopen", urlopen):
            total, found = trending.search("CVE in:name")
        self.assertEqual((total, len(found)), (101, 101))
        params = [parse_qs(urlparse(url).query) for url in urls]
        self.assertEqual(
            [(p["sort"], p["order"], p["page"]) for p in params],
            [(["updated"], ["desc"], ["1"]), (["updated"], ["desc"], ["2"])],
        )

    def test_cap_sensitive_search_stops_before_capped_pagination(self) -> None:
        urls, urlopen = self.replies(
            {"total_count": 1000, "incomplete_results": False,
             "items": [{"full_name": f"a/{n}"} for n in range(100)]},
        )
        with patch.object(trending.request, "urlopen", urlopen):
            with self.assertRaisesRegex(trending.SearchSaturated, "GitHub has 1000 repositories"):
                trending.search("CVE in:name", most=999)
        self.assertEqual(len(urls), 1)

    def test_empty_later_page_does_not_publish_a_partial_search(self) -> None:
        first = {'total_count': 110, 'incomplete_results': False,
                 'items': [{'full_name': f'a/{n}'} for n in range(100)]}
        empty = {'total_count': 110, 'incomplete_results': False, 'items': []}
        urls, urlopen = self.replies(*(first, empty) * 3)
        with patch.object(trending.request, 'urlopen', urlopen):
            with self.assertRaisesRegex(RuntimeError, 'only 100 of 110'):
                trending.search('CVE in:name')
        self.assertEqual([parse_qs(urlparse(url).query)['page'][0] for url in urls], ['1', '2'] * 3)

    def test_rename_across_pages_does_not_complete_search(self) -> None:
        first = [{"id": n + 1, "full_name": f"a/{n}"} for n in range(100)]
        pages = (
            {"total_count": 101, "incomplete_results": False, "items": first},
            {"total_count": 101, "incomplete_results": False,
             "items": [{"id": 1, "full_name": "b/renamed"}]},
            {"total_count": 101, "incomplete_results": False, "items": []},
        )
        urls, urlopen = self.replies(*pages * 3)
        with patch.object(trending.request, "urlopen", urlopen):
            with self.assertRaisesRegex(trending.IncompleteSearch, "only 100 of 101"):
                trending.search("CVE in:name")
        self.assertEqual([parse_qs(urlparse(url).query)['page'][0] for url in urls],
                         ['1', '2', '3'] * 3)

    def test_shrinking_total_does_not_hide_an_incomplete_search(self) -> None:
        first = {'total_count': 101, 'incomplete_results': False,
                 'items': [{'full_name': f'a/{n}'} for n in range(100)]}
        lower = {'total_count': 100, 'incomplete_results': False,
                 'items': [{'full_name': f'a/{n}'} for n in range(100)]}
        empty = {'total_count': 100, 'incomplete_results': False, 'items': []}
        urls, urlopen = self.replies(first, empty, lower, empty, lower, empty)
        with patch.object(trending.request, 'urlopen', urlopen):
            with self.assertRaisesRegex(RuntimeError, 'only 100 of 101'):
                trending.search('CVE in:name')
        self.assertEqual([parse_qs(urlparse(url).query)['page'][0] for url in urls], ['1', '2'] * 3)

    def test_missing_total_cannot_turn_a_partial_search_into_success(self) -> None:
        _, urlopen = self.replies(
            {'total_count': 101, 'incomplete_results': False,
             'items': [{'full_name': f'a/{n}'} for n in range(100)]},
            {},
        )
        with patch.object(trending.request, 'urlopen', urlopen):
            with self.assertRaisesRegex(RuntimeError, 'malformed results'):
                trending.search('CVE in:name')

    def test_a_day_that_moves_while_it_is_read_is_split_into_pages(self) -> None:
        """Whenever GitHub is asked for hours that need several pages, their last repository leaves."""
        day = NOW.date() - timedelta(days=1)
        midnight = datetime.combine(day, datetime.min.time(), tzinfo=timezone.utc)
        query = f'"CVE" in:name,description,topics pushed:>={day} fork:false'
        spread = [midnight + timedelta(minutes=5 * index) for index in range(250)]
        burst = [midnight + timedelta(hours=14, seconds=index // 8) for index in range(320)]
        # hidden is what GitHub counts in the first minute and never shows.
        for hidden, moments in ((0, spread), (trending.HIDDEN_LIMIT, spread), (trending.HIDDEN_LIMIT + 1, spread),
                                (0, sorted(spread + burst))):
            listed = [(moment, {"id": index + 1, "full_name": f"acme/{index}"}) for index, moment in enumerate(moments)]
            asked: list[tuple[timedelta, int, int]] = []

            def urlopen(req, timeout):
                values = parse_qs(urlparse(req.full_url).query)
                low, high = (datetime.fromisoformat(value.replace("Z", "+00:00"))
                             for value in re.search(r"pushed:(\S+)\.\.(\S+)", values["q"][0]).groups())
                rows = [entry for entry in listed if low <= entry[0] <= high]
                count, page = len(rows) + hidden * (low == midnight), int(values["page"][0])
                asked.append((high - low, count, page))
                if count > 100 and page == 1 and high - low > timedelta(hours=1):
                    listed.remove(rows[-1])
                return io.BytesIO(json.dumps({"total_count": count, "items": [
                    row for _, row in rows[100 * (page - 1):100 * page]]}).encode())

            with self.subTest(hidden=hidden, rows=len(moments)), patch.object(trending.request, "urlopen", urlopen), \
                    redirect_stdout(io.StringIO()):
                if hidden > trending.HIDDEN_LIMIT:
                    with self.assertRaisesRegex(trending.IncompleteSearch, "only 72 of 78"):
                        trending.search_window(query, day, day)
                else:
                    rows = trending.search_window(query, day, day)[1]
                    self.assertLessEqual({row["id"] for _, row in listed}, {row["id"] for row in rows})
                # Besides the whole day only what is too short to be halved is read over several pages.
                self.assertEqual({width for width, count, page in asked
                                  if count > 100 and page > 1 and width > timedelta(minutes=1)},
                                 {timedelta(days=1, seconds=-1)})
                self.assertLess(len(asked), 60)

    def test_places_github_always_leaves_empty_are_not_missing(self) -> None:
        def pages(shown: int) -> tuple[dict, dict]:
            return tuple({'total_count': 200, 'incomplete_results': False,
                          'items': [{'full_name': f'a/{n}'} for n in span]}
                         for span in (range(100), range(100, shown)))

        for shown, readings in ((199, 2), (195, 2), (194, 3)):
            urls, urlopen = self.replies(*pages(shown) * 3)
            with self.subTest(shown=shown), patch.object(trending.request, 'urlopen', urlopen), \
                    redirect_stdout(io.StringIO()):
                if readings == 3:
                    with self.assertRaisesRegex(trending.IncompleteSearch, f'only {shown} of 200'):
                        trending.search('CVE in:name', limit=200)
                else:
                    self.assertEqual(len(trending.search('CVE in:name', limit=200)[1]), shown)
            self.assertEqual(len([url for url in urls if parse_qs(urlparse(url).query)['page'] == ['1']]), readings)

    def test_replay_finishes_its_pages_and_keeps_the_newest_two_hundred(self) -> None:
        older = [{"id": index + 1, "full_name": f"a/{index}",
                  "updated_at": "2026-01-01T00:00:00Z"} for index in range(199)]
        older[0]["updated_at"] = "2025-01-01T00:00:00Z"
        new_page_one = {"id": 200, "full_name": "a/200", "updated_at": "2026-01-02T00:00:00Z"}
        new_page_two = {"id": 201, "full_name": "a/201", "updated_at": "2026-01-03T00:00:00Z"}
        pages = [
            {"total_count": 200, "incomplete_results": False, "items": older[:100]},
            {"total_count": 200, "incomplete_results": False, "items": older[100:]},
            {"total_count": 200, "incomplete_results": False, "items": older[:99] + [new_page_one]},
            {"total_count": 200, "incomplete_results": False, "items": older[100:] + [new_page_two]},
        ]
        urls, urlopen = self.replies(*pages)
        with patch.object(trending.request, "urlopen", urlopen):
            total, rows = trending.search("CVE in:name", limit=200)
        self.assertEqual((total, len(rows)), (200, 200))
        self.assertEqual([row["id"] for row in rows[:2]], [201, 200])
        self.assertNotIn(1, {row["id"] for row in rows})
        self.assertEqual([parse_qs(urlparse(url).query)["page"][0] for url in urls],
                         ["1", "2", "1", "2"])

    def test_missing_id_does_not_inflate_coverage_in_either_order(self) -> None:
        known = {"id": 7, "full_name": "acme/x"}
        missing = {"id": 0, "full_name": "ACME/X"}
        empty = {"total_count": 2, "incomplete_results": False, "items": []}
        for pair in ((known, missing), (missing, known)):
            with self.subTest(first=pair[0]["id"]):
                page = {"total_count": 2, "incomplete_results": False, "items": list(pair)}
                urls, urlopen = self.replies(*(page, empty) * 3)
                with patch.object(trending.request, "urlopen", urlopen):
                    with self.assertRaisesRegex(trending.IncompleteSearch, "only 1 of 2"):
                        trending.search("CVE in:name")
                self.assertEqual(len(urls), 6)

    def test_reused_name_keeps_conflicting_positive_ids_distinct(self) -> None:
        observations = [
            {"id": 7, "full_name": "acme/old"},
            {"id": 7, "full_name": "acme/new"},
            {"id": 8, "full_name": "acme/old"},
        ]
        _, urlopen = self.replies({"total_count": 2, "incomplete_results": False,
                                   "items": observations})
        with patch.object(trending.request, "urlopen", urlopen):
            total, rows = trending.search("CVE in:name")
        self.assertEqual(total, 2)
        self.assertEqual({row["id"]: row["full_name"] for row in rows},
                         {7: "acme/new", 8: "acme/old"})

    def test_name_collision_replays_until_both_current_owners_are_known(self) -> None:
        first = {"total_count": 2, "incomplete_results": False,
                 "items": [{"id": 7, "full_name": "acme/x"},
                           {"id": 8, "full_name": "acme/x"}]}
        empty = {"total_count": 2, "incomplete_results": False, "items": []}
        second = {"total_count": 2, "incomplete_results": False,
                  "items": [{"id": 7, "full_name": "acme/y"},
                            {"id": 8, "full_name": "acme/x"}]}
        urls, urlopen = self.replies(first, empty, second)
        with patch.object(trending.request, "urlopen", urlopen):
            total, rows = trending.search("CVE in:name")
        self.assertEqual((total, {row["id"]: row["full_name"] for row in rows}),
                         (2, {7: "acme/y", 8: "acme/x"}))
        self.assertEqual([parse_qs(urlparse(url).query)["page"][0] for url in urls],
                         ["1", "2", "1"])

    def test_days_and_distinct_queries_keep_more_than_one_thousand(self) -> None:
        start, end = NOW.date() - timedelta(days=1), NOW.date()
        query = f'"CVE" in:name pushed:>={start} fork:false'
        first = [{"id": index + 1, "full_name": f"acme/{index}"} for index in range(500)]
        second = [{"id": index + 501, "full_name": f"acme/{index + 500}"}
                  for index in range(501)]
        with patch.object(trending, "search", side_effect=self.answers(first, second)):
            total, rows = trending.search_window(query, start, end)
        self.assertEqual((total, len(rows)), (1001, 1001))

        with patch.object(trending, "discovery_search_terms", return_value=["in:name", "in:readme"]), \
                patch.object(trending, "load_reviews", return_value=[]), \
                patch.object(trending, "search", side_effect=[(500, first), (501, second)]):
            total, rows = trending.search_candidates("CVE-2026", "pushed:>=2026-01-01")
        self.assertEqual((total, len(rows)), (1001, 1001))

    def test_an_idless_rename_alias_is_not_a_second_repository(self) -> None:
        common = [{"id": index + 1, "full_name": f"acme/{index}"} for index in range(99)]
        old = {"id": 0, "full_name": "acme/old"}
        identified = {"id": 700, "full_name": "acme/old"}
        renamed = {"id": 700, "full_name": "acme/new"}
        full = lambda items: {"total_count": 101, "incomplete_results": False, "items": items}
        urls, urlopen = self.replies(
            full(common + [old]), full([]),
            full(common + [identified]), full([renamed]), full([]),
            full(common + [identified]), full([renamed]), full([]),
        )
        with patch.object(trending.request, "urlopen", urlopen):
            with self.assertRaisesRegex(trending.IncompleteSearch, "only 100 of 101"):
                trending.search("CVE in:name")
        self.assertEqual(len(urls), 8)

    def test_daily_aggregation_keeps_replacement_ownership_in_observation_order(self) -> None:
        day = NOW.date()
        query = f'"CVE" in:name pushed:>={day} fork:false'
        old = {"id": 7, "full_name": "acme/x", "updated_at": "2026-01-01T00:00:00Z"}
        replacement = {"id": 8, "full_name": "acme/x", "updated_at": "2026-01-02T00:00:00Z"}
        with patch.object(trending, "search", side_effect=self.answers([old, replacement])):
            _, rows = trending.search_window(query, day, day, include_nonpublic=True)
        self.assertEqual([row["id"] for row in rows], [8])

    def test_completed_days_preserve_an_idless_alias_across_a_rename(self) -> None:
        start, end = NOW.date() - timedelta(days=1), NOW.date()
        query = f'"CVE" in:name pushed:>={start} fork:false'
        with patch.object(trending, "search", side_effect=self.answers(
                [{"full_name": "acme/old"}],
                [{"id": 7, "full_name": "acme/old"}, {"id": 7, "full_name": "acme/new"}])):
            _, rows = trending.search_window(query, start, end)
        self.assertEqual([(row["id"], row["full_name"]) for row in rows], [(7, "acme/new")])

    def test_candidate_owner_uses_observation_order_after_search_sorting(self) -> None:
        old = {"id": 7, "full_name": "acme/x", "updated_at": "2026-01-01T00:00:00Z",
               "description": "old"}
        replacement = {"id": 8, "full_name": "acme/x", "updated_at": "2026-01-02T00:00:00Z",
                       "description": "new"}
        _, urlopen = self.replies({"total_count": 1, "incomplete_results": False,
                                   "items": [old, replacement]})
        with patch.object(trending.request, "urlopen", urlopen), \
                patch.object(trending, "discovery_search_terms", return_value=["in:name"]), \
                patch.object(trending, "load_reviews", return_value=[]):
            total, rows = trending.search_candidates("CVE-2026", "pushed:>=2026-01-01")
        self.assertEqual((total, [(row["id"], row["description"]) for row in rows]),
                         (1, [(8, "new")]))

    def test_raw_rename_displaces_a_previous_querys_name_owner(self) -> None:
        old = {"id": 7, "full_name": "acme/x"}
        displaced = {"id": 8, "full_name": "acme/x"}
        renamed = {"id": 8, "full_name": "acme/y"}
        _, urlopen = self.replies(
            {"total_count": 1, "incomplete_results": False, "items": [old]},
            {"total_count": 1, "incomplete_results": False,
             "items": [displaced, renamed]},
        )
        with patch.object(trending.request, "urlopen", urlopen), \
                patch.object(trending, "discovery_search_terms", return_value=["in:name", "in:readme"]), \
                patch.object(trending, "load_reviews", return_value=[]):
            total, rows = trending.search_candidates("CVE", "pushed:>=2026-01-01")
        self.assertEqual((total, [(row["id"], row["full_name"]) for row in rows]),
                         (1, [(8, "acme/y")]))

    def test_public_cap_uses_the_current_name_owner(self) -> None:
        rows = trending.RepositoryObservations()
        for index in range(199):
            rows.add({"id": index + 10, "full_name": f"acme/{index}",
                      "updated_at": "2026-01-03T00:00:00Z"})
        rows.add({"id": 7, "full_name": "acme/x",
                  "updated_at": "2026-01-01T00:00:00Z"})
        rows.add({"id": 8, "full_name": "acme/x",
                  "updated_at": "2026-01-01T00:00:00Z"})
        self.assertEqual(len(rows), 201)
        selected = rows.values(current_names=True, limit=200)
        self.assertEqual(len(selected), 200)
        self.assertIn(8, {row["id"] for row in selected})
        self.assertNotIn(7, {row["id"] for row in selected})

    def test_historical_alias_cannot_duplicate_a_current_repository(self) -> None:
        rows = trending.RepositoryObservations()
        rows.add({"id": 7, "full_name": "acme/a"})
        rows.add({"id": 7, "full_name": "acme/b"})
        rows.add({"id": 8, "full_name": "acme/b"})
        self.assertEqual([(row["id"], row["full_name"]) for row in
                          rows.values(current_names=True)], [(8, "acme/b")])

    def test_newer_missing_id_metadata_preserves_identity_and_visibility(self) -> None:
        rows = trending.RepositoryObservations()
        rows.add({"id": 13, "full_name": "acme/poc", "pushed_at": "2026-01-01T00:00:00Z",
                  "stargazers_count": 1})
        rows.add({"id": 0, "full_name": "ACME/POC", "pushed_at": "2026-01-02T00:00:00Z",
                  "stargazers_count": 2, "private": True})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows.values(), [])
        rows.add({"full_name": "acme/poc", "pushed_at": "2026-01-03T00:00:00Z",
                  "stargazers_count": 3, "private": False})
        self.assertEqual([(row["id"], row["stargazers_count"]) for row in rows.values()], [(13, 3)])

    def test_id_added_after_newer_idless_metadata_keeps_the_newer_row(self) -> None:
        rows = trending.RepositoryObservations()
        rows.add({"id": 0, "full_name": "acme/poc", "pushed_at": "2026-01-03T00:00:00Z",
                  "stargazers_count": 100})
        rows.add({"id": 13, "full_name": "acme/poc", "pushed_at": "2026-01-02T00:00:00Z",
                  "stargazers_count": 3})
        self.assertEqual([(row["id"], row["stargazers_count"]) for row in rows.values()],
                         [(13, 100)])

    def test_renamed_placeholder_keeps_newer_metadata_than_an_old_name(self) -> None:
        rows = trending.RepositoryObservations()
        rows.add({"id": 7, "full_name": "acme/old", "updated_at": "2026-01-03T00:00:00Z",
                  "stargazers_count": 1})
        rows.add({"full_name": "acme/new", "updated_at": "2026-01-02T00:00:00Z",
                  "stargazers_count": 100})
        rows.add({"id": 7, "full_name": "acme/new", "updated_at": "2026-01-01T00:00:00Z",
                  "stargazers_count": 3})
        self.assertEqual([(row["id"], row["full_name"], row["stargazers_count"])
                          for row in rows.values(current_names=True)],
                         [(7, "acme/new", 100)])

    def test_updated_time_breaks_equal_push_recency(self) -> None:
        rows = trending.RepositoryObservations()
        rows.add({"full_name": "acme/poc", "updated_at": "2026-01-01T00:00:00Z",
                  "pushed_at": "2026-01-03T00:00:00Z", "stargazers_count": 1})
        rows.add({"id": 7, "full_name": "acme/poc", "updated_at": "2026-01-03T00:00:00Z",
                  "pushed_at": "2026-01-03T00:00:00Z", "stargazers_count": 2})
        self.assertEqual(rows.values()[0]["stargazers_count"], 2)

    def test_later_push_breaks_an_equal_update_timestamp(self) -> None:
        rows = trending.RepositoryObservations()
        rows.add({"id": 13, "full_name": "acme/poc", "updated_at": "2026-01-02T12:00:00Z",
                  "pushed_at": "2026-01-02T10:00:00Z"})
        rows.add({"id": 13, "full_name": "acme/poc", "updated_at": "2026-01-02T12:00:00Z",
                  "pushed_at": "2026-01-02T12:00:00Z"})
        self.assertEqual(rows.values()[0]["pushed_at"], "2026-01-02T12:00:00Z")

    def test_retries_reconcile_id_aliases_from_rest_pages(self) -> None:
        day = NOW.date()
        query = f'"CVE" in:name pushed:>={day} fork:false'
        empty = {"total_count": 10, "incomplete_results": False, "items": []}
        pages = []
        for row in ({"id": 7, "full_name": "acme/x"},
                    {"id": 0, "full_name": "ACME/X"},
                    {"id": 7, "full_name": "acme/x"}):
            pages.extend([{"total_count": 10, "incomplete_results": False, "items": [row]}, empty])
        urls, urlopen = self.replies(*pages)
        with patch.object(trending.request, "urlopen", urlopen):
            with self.assertRaisesRegex(trending.IncompleteSearch, "only 1 of 10"):
                trending.search_window(query, day, day)
        self.assertEqual([parse_qs(urlparse(url).query)["page"][0] for url in urls], ["1", "2"] * 3)

    def test_daily_coverage_counts_nonpublic_rows_but_returns_public_only(self) -> None:
        day = NOW.date()
        query = f'"CVE" in:name pushed:>={day} fork:false'
        page = {"total_count": 2, "incomplete_results": False,
                "items": [{"id": 1, "full_name": "acme/private", "private": True},
                          {"id": 2, "full_name": "acme/public"}]}
        urls, urlopen = self.replies(*(page, {**page, "items": []}) * 3)
        with patch.object(trending.request, "urlopen", urlopen):
            total, rows = trending.search_window(query, day, day)
        self.assertEqual((total, [row["full_name"] for row in rows]), (2, ["acme/public"]))
        self.assertEqual(len(urls), 1)

    def test_later_daily_visibility_replaces_an_earlier_public_observation(self) -> None:
        start, end = NOW.date() - timedelta(days=1), NOW.date()
        query = f'"CVE" in:name pushed:>={start} fork:false'
        with patch.object(trending, "search", side_effect=self.answers(
                [{"id": 7, "full_name": "acme/poc", "private": False}],
                [{"id": 7, "full_name": "acme/poc", "private": True}])):
            self.assertEqual(trending.search_window(query, start, end), (2, []))

    def test_later_successful_query_refreshes_candidate_without_losing_id(self) -> None:
        old = {"id": 13, "full_name": "acme/poc", "pushed_at": "2026-01-01T00:00:00Z"}
        new = {"full_name": "ACME/POC", "pushed_at": "2026-01-02T00:00:00Z"}
        with patch.object(trending, "discovery_search_terms", return_value=["in:name", "in:readme"]), \
                patch.object(trending, "load_reviews", return_value=[]), \
                patch.object(trending, "search", side_effect=[(1, [old]), (1, [new])]):
            total, rows = trending.search_candidates("CVE", "pushed:>=2026-01-01")
        self.assertEqual(total, 1)
        self.assertEqual((rows[0]["id"], rows[0]["pushed_at"]), (13, "2026-01-02T00:00:00Z"))

    def test_later_nonpublic_query_removes_an_earlier_public_candidate(self) -> None:
        public = {"id": 13, "full_name": "acme/poc", "private": False}
        private = {"id": 13, "full_name": "acme/poc", "private": True}
        with patch.object(trending, "discovery_search_terms", return_value=["in:name", "in:readme"]), \
                patch.object(trending, "load_reviews", return_value=[]), \
                patch.object(trending, "search", side_effect=[(1, [public]), (1, [private])]) as search:
            total, rows = trending.search_candidates("CVE", "pushed:>=2026-01-01")
        self.assertEqual((total, rows), (0, []))
        self.assertTrue(all(call.kwargs["include_nonpublic"] for call in search.call_args_list))

    def test_private_update_survives_the_readme_candidate_cap(self) -> None:
        existing = {"id": 13, "full_name": "acme/existing", "private": False}
        private = {"id": 13, "full_name": "acme/existing", "private": True}
        newer = [{"id": 14, "full_name": "acme/new-a", "updated_at": "2026-01-03T00:00:00Z"},
                 {"id": 15, "full_name": "acme/new-b", "updated_at": "2026-01-02T00:00:00Z"}]
        older = {"id": 16, "full_name": "acme/older", "updated_at": "2026-01-01T00:00:00Z"}
        real_search = trending.search

        def search(query, **kwargs):
            if "in:name" in query:
                return 1, [existing]
            return real_search(query, **kwargs)

        _, urlopen = self.replies({"total_count": 4, "incomplete_results": False,
                                   "items": [private, *newer, older]})
        with patch.object(trending.request, "urlopen", urlopen), \
                patch.object(trending, "search", side_effect=search), \
                patch.object(trending, "LANDED_LIMIT", 2), \
                patch.object(trending, "discovery_search_terms", return_value=["in:name", "in:readme"]), \
                patch.object(trending, "load_reviews", return_value=[]):
            total, rows = trending.search_candidates("CVE", "pushed:>=2026-01-01")
        self.assertEqual((total, {row["id"] for row in rows}), (2, {14, 15}))

    def test_just_landed_and_finish_expose_recovery_or_persistent_gap(self) -> None:
        def reading(total: int, *names: str) -> tuple[dict, dict]:
            items = [{"id": index, "full_name": name} for index, name in enumerate(names, len(names[0]))]
            return tuple({"total_count": total, "incomplete_results": False, "items": rows} for rows in (items, []))

        for payloads, expected in (((*reading(2, "acme/first"), *reading(2, "acme/second")), 0),
                                   (reading(10, "acme/first") * 3, trending.PARTIAL_EXIT)):
            with self.subTest(expected=expected):
                urls, urlopen = self.replies(*payloads)
                judged = []

                def qualify(batch, _token):
                    judged.extend(row["full_name"] for row in batch)
                    return [], {}

                with patch.object(trending.request, "urlopen", urlopen), \
                        patch.object(trending, "LANDED_DAYS", 0), \
                        patch.object(trending, "discovery_search_terms", return_value=["in:name"]), \
                        patch.object(trending, "load_reviews", return_value=[]), \
                        patch.object(trending, "qualifying_repositories", side_effect=qualify), \
                        patch.object(trending, "published_repositories", return_value=[]), \
                        patch.object(trending, "INCOMPLETE", []), patch.object(trending, "SUMMARY", []), \
                        patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}), \
                        redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    trending.just_landed("", {}, index_pending=[])
                    self.assertEqual(trending.finish(1, 100), expected)
                    if expected:
                        self.assertRegex("\n".join(trending.SUMMARY),
                                         r"IncompleteSearch: GitHub search returned only 1 of 10 repositories .*"
                                         r"pushed:\d{4}-\d\d-\d\dT00:00:00Z\.\.")
                    else:
                        self.assertCountEqual(judged, ["acme/first", "acme/second"])
                self.assertEqual(len(urls), len(payloads))

    def test_nonpublic_search_result_is_excluded_without_counting_as_missing(self) -> None:
        _, urlopen = self.replies({'total_count': 2, 'incomplete_results': False,
            'items': [{'full_name': 'a/public'}, {'full_name': 'a/private', 'private': True}]})
        with patch.object(trending.request, 'urlopen', urlopen):
            self.assertEqual(trending.search('CVE in:name'), (2, [{'full_name': 'a/public'}]))

    def test_incomplete_results_are_retried_and_never_returned(self) -> None:
        partial = {"total_count": 9, "incomplete_results": True, "items": [{"full_name": "a/b"}]}
        complete = {"total_count": 1, "incomplete_results": False, "items": [{"full_name": "a/b"}]}
        with patch.object(trending.time, "sleep"):
            _, urlopen = self.replies(partial, complete)
            with patch.object(trending.request, "urlopen", urlopen):
                self.assertEqual(trending.search("CVE in:name"), (1, [{"full_name": "a/b"}]))
            _, urlopen = self.replies(partial, partial, partial)
            with patch.object(trending.request, "urlopen", urlopen), self.assertRaises(RuntimeError):
                trending.search("CVE in:name")

    def test_rate_limit_headers_control_retry_delay(self) -> None:
        for headers, expected in [({"Retry-After": "42"}, 42),
                                  ({"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1040"}, 41),
                                  ({"X-RateLimit-Remaining": "99", "X-RateLimit-Reset": "2000"}, 60)]:
            response = io.BytesIO(b'{"total_count":0,"items":[]}')
            with self.subTest(headers=headers), patch.object(trending.time, "time", return_value=1000), \
                    patch.object(trending.request, "urlopen", side_effect=[HTTPError("url", 403, "limited", headers, None), response]):
                self.sleep.reset_mock()
                self.assertEqual(trending.search("CVE in:name"), (0, []))
                self.sleep.assert_any_call(expected)

    def test_rate_limit_wait_past_the_budget_stops_instead_of_sleeping(self) -> None:
        limited = HTTPError("url", 403, "limited", {"Retry-After": "42"}, None)
        with patch.object(trending, "DEADLINE", trending.time.monotonic() + 10), \
                patch.object(trending.request, "urlopen", side_effect=[limited]) as fetch:
            with self.assertRaisesRegex(trending.OutOfTime, "42s wait"):
                trending.search("CVE in:name")
        self.assertEqual(fetch.call_count, 1)
        self.assertNotIn(42, [call.args[0] for call in self.sleep.call_args_list])

    def test_search_calls_are_paced_and_bounded(self) -> None:
        urls, urlopen = self.replies(*[
            {"total_count": 5000, "items": [{"full_name": f"a/{i + page * 100}"} for i in range(100)]}
            for page in range(3)])
        with patch.object(trending.request, "urlopen", urlopen), \
                patch.object(trending.time, "monotonic", return_value=100), \
                patch.object(trending, "github_token", return_value="token"):
            total, found = trending.search("CVE poc in:readme", limit=200)
        self.assertEqual((total, len(found), len(urls)), (5000, 200, 2))
        self.assertTrue(any(call.args[0] >= 2 for call in self.sleep.call_args_list))

    def test_year_search_keeps_its_filters_and_lists_each_repository_once(self) -> None:
        urls, urlopen = self.replies(
            {"total_count": 101, "incomplete_results": False,
             "items": [{"full_name": f"a/{n}"} for n in range(100)]},
            # An update during the read shifts the pages; the boundary row comes back.
            {"total_count": 101, "incomplete_results": False,
             "items": [{"full_name": "A/99"}, {"full_name": "a/100"}]},
            *[{"total_count": 1, "incomplete_results": False,
               "items": [{"full_name": "A/100"}]} for _ in range(4)],
        )
        with patch.object(trending.request, "urlopen", urlopen), patch.object(trending, "load_reviews", return_value=[]):
            total, found = trending.search_year(2026, "2026-07-08")
        self.assertEqual((total, len(found), found[-1]["full_name"]), (101, 101, "a/100"))
        params = parse_qs(urlparse(urls[0]).query)
        self.assertEqual((params["sort"], params["order"]), (["updated"], ["desc"]))
        self.assertNotIn("s", params)
        self.assertEqual(
            params["q"][0].split()[:4],
            ['"CVE-2026"', "in:name,description,topics", "stars:>2", "pushed:>2026-07-08"],
        )
        self.assertTrue(all(row["_year"] == 2026 for row in found))


if __name__ == "__main__":
    unittest.main()
