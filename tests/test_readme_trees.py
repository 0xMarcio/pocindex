from __future__ import annotations

import io
import base64
import hashlib
import signal
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import update_cves

SHA = "a" * 40
TREE_A = "b" * 40
TREE_B = "c" * 40
TREE_INNER = "d" * 40
CVE_A = "CVE-2022-25638"
CVE_B = "CVE-2021-9999"
NAME = "researcher/cve-collection"


def repository(*, names=(CVE_A, CVE_B)):
    return {
        "nameWithOwner": NAME,
        "url": f"https://github.com/{NAME}",
        "pushedAt": "2026-12-20T06:00:00Z",
        "defaultBranchRef": {"target": {"oid": SHA}},
        "root": {"entries": [{"name": name, "type": "tree"} for name in names]
                 + [{"name": "README.md", "type": "blob"}]},
        **{field: None for field in update_cves.README_PATHS},
        "readmeMd": {"__typename": "Blob", "text": f"Proof of concept for {CVE_A} and {CVE_B}.",
                     "isBinary": False, "isTruncated": False},
    }


def tree(*entries, truncated=False):
    return {"tree": list(entries), "truncated": truncated}


class ReadmeTreeTests(unittest.TestCase):
    def test_complete_recursive_tree_uses_one_request(self):
        listing = tree(
            {"path": CVE_A, "type": "tree", "sha": TREE_A},
            {"path": CVE_B, "type": "tree", "sha": TREE_B},
            {"path": f"{CVE_A}/exploit.py", "type": "blob"},
            {"path": f"{CVE_B}/README.md", "type": "blob"},
        )
        with patch.object(update_cves, "http_json", return_value=listing) as fetch:
            self.assertEqual(update_cves.readme_nested_source_cves(repository(), {}), {CVE_A})
        self.assertEqual(fetch.call_args.args[0],
                         f"https://api.github.com/repos/{NAME}/git/trees/{SHA}?recursive=1")
        fetch.assert_called_once()

    def test_completed_new_revision_can_wait_for_classification(self):
        progress = {NAME: {"revision": "f" * 40, "trees": {"e" * 40: False}}}
        listing = tree(
            {"path": CVE_A, "type": "tree", "sha": TREE_A},
            {"path": CVE_B, "type": "tree", "sha": TREE_B},
            {"path": f"{CVE_A}/exploit.py", "type": "blob"},
            {"path": f"{CVE_B}/README.md", "type": "blob"},
        )
        with patch.object(update_cves, "http_json", return_value=listing) as fetch:
            found = update_cves.readme_nested_source_cves(
                repository(), {}, progress=progress, keep_progress=True)
        self.assertEqual(found, {CVE_A})
        self.assertEqual(progress, {NAME: {"revision": SHA,
                                          "trees": {TREE_A: True, TREE_B: False}}})
        fetch.assert_called_once()

    def test_truncated_repository_scans_only_relevant_pinned_directories(self):
        calls = []
        responses = {
            f"{SHA}?recursive=1": tree(truncated=True),
            SHA: tree({"path": CVE_A, "type": "tree", "sha": TREE_A},
                      {"path": CVE_B, "type": "tree", "sha": TREE_B},
                      {"path": "unrelated", "type": "tree", "sha": "e" * 40}),
            f"{TREE_A}?recursive=1": tree(truncated=True),
            TREE_A: tree({"path": "nested", "type": "tree", "sha": TREE_INNER}),
            TREE_INNER: tree({"path": "exploit.py", "type": "blob"}),
            f"{TREE_B}?recursive=1": tree({"path": "README.md", "type": "blob"}),
        }

        def fetch(url, **_kwargs):
            suffix = url.rsplit("/git/trees/", 1)[1]
            calls.append(suffix)
            return responses[suffix]

        with patch.object(update_cves, "http_json", side_effect=fetch):
            self.assertEqual(update_cves.readme_nested_source_cves(repository(), {}), {CVE_A})
        self.assertEqual(calls, [f"{SHA}?recursive=1", SHA, f"{TREE_B}?recursive=1",
                                 f"{TREE_A}?recursive=1", TREE_A, TREE_INNER])

    def test_incomplete_or_inconsistent_listing_never_becomes_absence(self):
        cases = [
            {SHA: tree(truncated=True)},
            {SHA: tree({"path": CVE_A, "type": "tree", "sha": TREE_A})},
            {SHA: tree({"path": CVE_A, "type": "tree", "sha": TREE_A},
                       {"path": CVE_B, "type": "tree", "sha": TREE_B}),
             f"{TREE_B}?recursive=1": tree(),
             f"{TREE_A}?recursive=1": tree(truncated=True), TREE_A: tree(truncated=True)},
        ]
        for responses in cases:
            def fetch(url, **_kwargs):
                suffix = url.rsplit("/git/trees/", 1)[1]
                return tree(truncated=True) if suffix == f"{SHA}?recursive=1" else responses[suffix]

            with self.subTest(responses=responses), patch.object(update_cves, "http_json", side_effect=fetch):
                with self.assertRaises(RuntimeError):
                    update_cves.readme_nested_source_cves(repository(), {})

    def test_interrupted_deep_scan_resumes_at_pinned_pending_tree(self):
        progress = {}
        calls = []
        responses = {
            f"{SHA}?recursive=1": tree(truncated=True),
            SHA: tree({"path": CVE_A, "type": "tree", "sha": TREE_A},
                      {"path": CVE_B, "type": "tree", "sha": TREE_B},
                      {"path": "README.md", "type": "blob"}),
            f"{TREE_B}?recursive=1": tree({"path": "notes.txt", "type": "blob"}),
            f"{TREE_A}?recursive=1": tree(truncated=True),
            TREE_A: tree({"path": "nested", "type": "tree", "sha": TREE_INNER}),
            TREE_INNER: tree({"path": "exploit.py", "type": "blob"}),
        }
        fail_once = True

        def fetch(url, **_kwargs):
            nonlocal fail_once
            suffix = url.rsplit("/git/trees/", 1)[1]
            calls.append(suffix)
            if suffix == TREE_INNER and fail_once:
                fail_once = False
                raise update_cves.ReadmeBudgetExhausted("interrupted")
            return responses[suffix]

        with patch.object(update_cves, "http_json", side_effect=fetch):
            with self.assertRaises(update_cves.ReadmeBudgetExhausted):
                update_cves.readme_nested_source_cves(repository(), {}, progress=progress)
            self.assertEqual(progress[NAME]["trees"], {TREE_B: False})
            self.assertEqual(progress[NAME]["active"], {
                "root": TREE_A, "pending": [TREE_INNER], "visited": [TREE_A]})
            first_calls = list(calls)
            self.assertEqual(update_cves.readme_nested_source_cves(repository(), {}, progress=progress), {CVE_A})
        self.assertEqual(calls[len(first_calls):], [SHA, TREE_INNER])
        self.assertEqual(progress, {})

    def test_changed_revision_does_not_reuse_prior_tree_results(self):
        progress = {NAME: {"revision": "f" * 40, "trees": {TREE_A: False}}}
        listing = tree({"path": CVE_A, "type": "tree", "sha": TREE_A},
                       {"path": CVE_B, "type": "tree", "sha": TREE_B},
                       {"path": f"{CVE_A}/exploit.py", "type": "blob"})
        with patch.object(update_cves, "http_json", return_value=listing) as fetch:
            self.assertEqual(update_cves.readme_nested_source_cves(repository(), {}, progress=progress), {CVE_A})
        self.assertEqual(fetch.call_count, 1)
        self.assertEqual(progress, {})

    def test_root_request_interruption_remembers_recursive_truncation(self):
        progress = {}
        calls = []
        responses = {
            f"{SHA}?recursive=1": tree(truncated=True),
            SHA: tree({"path": CVE_A, "type": "tree", "sha": TREE_A},
                      {"path": CVE_B, "type": "tree", "sha": TREE_B}),
            f"{TREE_A}?recursive=1": tree({"path": "exploit.py", "type": "blob"}),
            f"{TREE_B}?recursive=1": tree(),
        }
        interrupted = True

        def fetch(url, **_kwargs):
            nonlocal interrupted
            suffix = url.rsplit("/git/trees/", 1)[1]
            calls.append(suffix)
            if suffix == SHA and interrupted:
                interrupted = False
                raise update_cves.ReadmeBudgetExhausted("root interrupted")
            return responses[suffix]

        with patch.object(update_cves, "http_json", side_effect=fetch):
            with self.assertRaises(update_cves.ReadmeBudgetExhausted):
                update_cves.readme_nested_source_cves(repository(), {}, progress=progress)
            self.assertEqual(progress[NAME], {"revision": SHA, "trees": {}})
            self.assertEqual(update_cves.readme_nested_source_cves(repository(), {}, progress=progress), {CVE_A})
        self.assertEqual(calls.count(f"{SHA}?recursive=1"), 1)
        self.assertEqual(progress, {})

    def test_invalid_tree_entry_types_and_sha_are_reported(self):
        for entry in ({"path": CVE_A, "type": []},
                      {"path": CVE_A, "type": "tree", "sha": 123},
                      {"path": CVE_A, "type": "tree", "sha": "invalid"}):
            with self.subTest(entry=entry), patch.object(update_cves, "http_json",
                    return_value=tree(entry)):
                with self.assertRaisesRegex(RuntimeError, "invalid entries"):
                    update_cves.readme_nested_source_cves(repository(), {})

    def test_absolute_deadline_interrupts_slow_body_and_restores_alarm(self):
        previous = signal.getsignal(signal.SIGALRM)
        with patch.object(update_cves, "http_json", side_effect=lambda *_args, **_kwargs: time.sleep(0.2)):
            with self.assertRaises(update_cves.ReadmeBudgetExhausted):
                update_cves.readme_nested_source_cves(repository(), {},
                    deadline=time.monotonic() + 0.04)
        self.assertEqual(signal.getsignal(signal.SIGALRM), previous)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0], 0)

    def test_invalid_json_and_utf8_are_retried_then_reported(self):
        for body in (b"{", b"\xff"):
            with self.subTest(body=body), patch.object(update_cves.request, "urlopen",
                                                       side_effect=lambda *_args, **_kwargs: io.BytesIO(body)) as fetch, \
                    patch.object(update_cves.time, "sleep"):
                with self.assertRaisesRegex(RuntimeError, "Invalid JSON response"):
                    update_cves.http_json("https://api.github.com/example")
                self.assertEqual(fetch.call_count, 3)

        bodies = iter((b"{", b'{"truncated": false, "tree": []}'))
        with patch.object(update_cves.request, "urlopen",
                          side_effect=lambda *_args, **_kwargs: io.BytesIO(next(bodies))) as fetch, \
                patch.object(update_cves.time, "sleep"):
            self.assertEqual(update_cves.http_json("https://api.github.com/example")["tree"], [])
            self.assertEqual(fetch.call_count, 2)

    def test_bom_and_connection_reset(self):
        with patch.object(update_cves.request, "urlopen", return_value=io.BytesIO(b'\xef\xbb\xbf{"ok":true}')):
            self.assertEqual(update_cves.http_json("https://api.github.com/example"), {"ok": True})
        with patch.object(update_cves.request, "urlopen", side_effect=ConnectionResetError("peer reset")) as fetch, \
                patch.object(update_cves.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "Connection failed"):
                update_cves.http_json("https://api.github.com/example")
        self.assertEqual(fetch.call_count, 3)

    def test_deadline_limited_timeout_is_budget_exhaustion_on_final_attempt(self):
        for final in (TimeoutError("socket timed out"),
                      update_cves.error.URLError(TimeoutError("socket timed out"))):
            with self.subTest(final=final), patch.object(update_cves.request, "urlopen",
                    side_effect=[ConnectionResetError("reset"), ConnectionResetError("reset"), final]) as fetch, \
                    patch.object(update_cves.time, "sleep"):
                with self.assertRaises(update_cves.ReadmeBudgetExhausted):
                    update_cves.http_json("https://api.github.com/example",
                                          deadline=time.monotonic() + 1)
            self.assertEqual(fetch.call_count, 3)

    def test_slow_response_headers_are_bounded_on_main_and_worker_threads(self):
        release = threading.Event()

        def headers(_request, **_kwargs):
            release.wait(0.2)
            return io.BytesIO(b"{}")

        with patch.object(update_cves.request, "urlopen", side_effect=headers):
            with self.assertRaises(update_cves.ReadmeBudgetExhausted):
                update_cves.http_json("https://api.github.com/example",
                                      deadline=time.monotonic() + 0.03)
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(update_cves.http_json, "https://api.github.com/example",
                                     deadline=time.monotonic() + 0.03)
                with self.assertRaises(update_cves.ReadmeBudgetExhausted):
                    future.result(timeout=0.1)
        release.set()

    def test_deadline_bounds_streaming_response(self):
        class Streaming:
            reads = 0

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                pass

            def read1(self, _size):
                self.reads += 1
                if self.reads > 20:
                    raise AssertionError("Deadline failed to stop the streaming response")
                time.sleep(0.01)
                return b" "

        with patch.object(update_cves.request, "urlopen", return_value=Streaming()) as fetch:
            with self.assertRaises(update_cves.ReadmeBudgetExhausted):
                update_cves.http_json("https://api.github.com/example",
                                      deadline=time.monotonic() + 0.04)
        fetch.assert_called_once()


class ReadmeHydrationTests(unittest.TestCase):
    @staticmethod
    def blob(content: bytes) -> dict:
        oid = hashlib.sha1(f"blob {len(content)}\0".encode() + content).hexdigest()
        return {"sha": oid, "encoding": "base64", "size": len(content),
                "content": base64.b64encode(content).decode()}

    def decode_blob(self, content: bytes) -> tuple[str, tuple[str, str] | None]:
        blob = self.blob(content)
        with patch.object(update_cves, "http_json", return_value=blob):
            return update_cves.GitHubClient("test").fetch_blob_text(NAME, blob["sha"])

    def damaged_candidate(self, content: bytes, cve: str) -> dict:
        with redirect_stdout(io.StringIO()):
            text, markers = self.decode_blob(content)
        candidate = repository(names=(f"{cve}.json",))
        candidate["root"]["entries"][0]["type"] = "blob"
        candidate["nameWithOwner"] = "test/neutral"
        candidate["readmeMd"].update(text=text, _invalid_utf8_markers=markers)
        return candidate

    def test_truncated_readme_uses_verified_pinned_blob(self):
        content = f"Proof of concept for {CVE_A}.".encode()
        blob = self.blob(content)
        candidate = repository()
        candidate["readmeMd"].update(oid=blob["sha"], text=content[:12].decode(), isTruncated=True)
        graphql = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "http_json", side_effect=[graphql, blob]) as fetch:
            hydration = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(len(hydration), 5)
        self.assertEqual(hydration[1][NAME], content.decode())
        self.assertEqual(hydration[4], {})
        self.assertEqual(fetch.call_args.args[0],
                         f"https://api.github.com/repos/{NAME}/git/blobs/{blob['sha']}")

    def test_sparse_invalid_utf8_after_graphql_prefix_reaches_classification(self):
        content = b"padding\n" * 64001 + b"e\xffploit\nProof of concept for " + CVE_A.encode() + \
            b" in src/" + CVE_A.encode() + b".py"
        blob = self.blob(content)
        candidate = repository(names=("src",))
        candidate["readmeMd"].update(oid=blob["sha"], text=content[:512000].decode(), isTruncated=True)
        graphql = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
        output = io.StringIO()
        with patch.object(update_cves, "http_json", side_effect=[graphql, blob]), \
                redirect_stdout(output):
            hydration = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(hydration[4], {})
        self.assertIn(CVE_A, hydration[1][NAME])
        self.assertEqual(update_cves.readme_source_path_cves(candidate), {CVE_A})
        self.assertEqual(update_cves.readme_old_cve_candidates(candidate, 2024), {CVE_A})
        self.assertIn(f"{NAME} contains 1 invalid UTF-8 bytes", output.getvalue())

    def test_invalid_utf8_does_not_complete_words_or_shorter_cve_ids(self):
        for content in (
            b"PoC CVE-2022-2563\xff8",
            b"PoC CVE-2022-2563\xff_8",
            b"PoC CVE-2022\xff25638",
            b"PoC CVE-2022-25638\xff. more",
        ):
            with self.subTest(content=content), redirect_stdout(io.StringIO()):
                text, _ = self.decode_blob(content)
            self.assertEqual(update_cves.extract_cves(text), set())
        with redirect_stdout(io.StringIO()):
            text, markers = self.decode_blob(b"e\xffploit CVE-2022-25638")
        self.assertFalse(update_cves.POC_RE.search(text))
        for content in (b"exploit\xff. CVE-2022-25638", b"\xffexploit CVE-2022-25638"):
            with self.subTest(content=content), redirect_stdout(io.StringIO()):
                damaged, _ = self.decode_blob(content)
            self.assertFalse(update_cves.POC_RE.search(damaged))
        candidate = repository(names=(f"{CVE_A}.json",))
        candidate["root"]["entries"][0]["type"] = "blob"
        candidate["nameWithOwner"] = "test/neutral"
        candidate["readmeMd"]["text"] = f"exploit {CVE_A}"
        self.assertEqual(update_cves.qualifying_repo_cves(candidate, 2022, []), {CVE_A})
        candidate["readmeMd"].update(text=text, _invalid_utf8_markers=markers)
        self.assertEqual(update_cves.qualifying_repo_cves(candidate, 2022, []), set())

    def test_invalid_utf8_preserves_two_intact_cves_and_clear_boundaries(self):
        with redirect_stdout(io.StringIO()):
            joined, _ = self.decode_blob(CVE_A.encode() + b"\xff" + CVE_B.encode())
            before, _ = self.decode_blob(b"PoC: \xff" + CVE_A.encode())
            after, _ = self.decode_blob(CVE_A.encode() + b" \xff more")
        self.assertEqual(update_cves.extract_cves(joined), {CVE_A, CVE_B})
        self.assertEqual(update_cves.extract_cves(before), {CVE_A})
        self.assertEqual(update_cves.extract_cves(after), {CVE_A})

    def test_damaged_source_path_token_cannot_restart_at_valid_root(self):
        candidate = repository(names=("src",))
        candidate["nameWithOwner"] = "test/neutral"
        candidate["readmeMd"]["text"] = f"PoC src/{CVE_A}.py"
        self.assertEqual(update_cves.readme_old_cve_candidates(candidate, 2024), {CVE_A})
        for content in (
            b"PoC other/\xffsrc/CVE-2022-25638.py",
            b"PoC other/\xff-src/CVE-2022-25638.py",
            b"PoC src/CVE-2022-2563_\xff8.py",
            b"PoC src/CVE-2022-2563\xff8.py",
        ):
            with self.subTest(content=content), redirect_stdout(io.StringIO()):
                text, markers = self.decode_blob(content)
                candidate["readmeMd"].update(text=text, _invalid_utf8_markers=markers)
                self.assertEqual(update_cves.readme_source_path_cves(candidate), set())
                self.assertEqual(update_cves.readme_old_cve_candidates(candidate, 2024), set())
        candidate["readmeMd"] = {"text": f"PoC: \ufffdsrc/{CVE_A}.py", "isBinary": False}
        self.assertEqual(update_cves.readme_source_path_cves(candidate), {CVE_A})
        candidate["readmeMd"]["text"] = f"PoC: src/{CVE_A}.py"
        self.assertEqual(update_cves.readme_source_path_cves(candidate), {CVE_A})

    def test_damaged_text_keeps_its_provenance_after_hydration(self):
        content = b"PoC src/br\xffken/CVE-2022-25638.py"
        blob = self.blob(content)
        candidate = repository(names=("src",))
        candidate["readmeMd"].update(oid=blob["sha"], text=None, isTruncated=True)
        graphql = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "http_json", side_effect=[graphql, blob]), \
                redirect_stdout(io.StringIO()):
            hydration = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(hydration[4], {})
        discovered = repository(names=("src",))
        discovered["nameWithOwner"] = "test/neutral"
        discovered["readmeMd"] = {"text": hydration[1][NAME]}
        self.assertEqual(update_cves.readme_source_path_cves(discovered), set())
        self.assertEqual(update_cves.readme_old_cve_candidates(discovered, 2024), set())

        denial = b"CVE-2014-6271. \xa0No PoC available."
        denial_blob = self.blob(denial)
        candidate = repository(names=("CVE-2014-6271.json",))
        candidate["root"]["entries"][0]["type"] = "blob"
        candidate["readmeMd"].update(oid=denial_blob["sha"], text=None, isTruncated=True)
        graphql = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "http_json", side_effect=[graphql, denial_blob]), \
                redirect_stdout(io.StringIO()):
            hydration = update_cves.GitHubClient("test").fetch_readmes([NAME])
        discovered = repository(names=("CVE-2014-6271.json",))
        discovered["root"]["entries"][0]["type"] = "blob"
        discovered["nameWithOwner"] = "test/neutral"
        discovered["readmeMd"] = {"text": hydration[1][NAME]}
        self.assertEqual(update_cves.qualifying_repo_cves(discovered, 2014, []), set())

    def test_damaged_boundaries_do_not_hide_denials_or_create_context(self):
        cve = "CVE-2014-6271"
        candidate = repository(names=(f"{cve}.json",))
        candidate["root"]["entries"][0]["type"] = "blob"
        candidate["nameWithOwner"] = "test/neutral"
        candidate["readmeMd"]["text"] = f"{cve}. PoC available."
        self.assertEqual(update_cves.qualifying_repo_cves(candidate, 2014, []), {cve})
        with redirect_stdout(io.StringIO()):
            text, markers = self.decode_blob(b"CVE-2014-6271. \xa0No PoC available.")
        candidate["readmeMd"].update(text=text, _invalid_utf8_markers=markers)
        self.assertEqual(update_cves.qualifying_repo_cves(candidate, 2014, []), set())

        candidate = repository(names=(f"{CVE_A}.json",))
        candidate["root"]["entries"][0]["type"] = "blob"
        candidate["nameWithOwner"] = "test/neutral"
        candidate["readmeMd"]["text"] = "exploit" + " " * 343 + CVE_A
        self.assertTrue(update_cves.readme_has_poc_context(update_cves.readme_text(candidate),
                                                             CVE_A, "test/neutral"))
        self.assertFalse(update_cves.readme_has_poc_context(
            update_cves.readme_text(candidate), CVE_A, "test/neutral", masked=True,
            region=(350, len(candidate["readmeMd"]["text"]))))
        self.assertEqual(update_cves.qualifying_repo_cves(candidate, 2022, []), {CVE_A})
        with redirect_stdout(io.StringIO()):
            text, markers = self.decode_blob(b"\xffexploit" + b" " * 343 + CVE_A.encode())
        candidate["readmeMd"].update(text=text, _invalid_utf8_markers=markers)
        self.assertFalse(update_cves.readme_has_poc_context(update_cves.readme_text(candidate),
                                                              CVE_A, "test/neutral"))
        self.assertEqual(update_cves.qualifying_repo_cves(candidate, 2022, []), set())

        simulation = b"\xffSimulation only, using a bundled mock server. Proof of concept for CVE-2019-1234."
        with redirect_stdout(io.StringIO()):
            text, markers = self.decode_blob(simulation)
        candidate["readmeMd"].update(text=text, _invalid_utf8_markers=markers)
        self.assertTrue(update_cves.readme_disclaims_exploit(update_cves.readme_text(candidate),
                                                               "CVE-2019-1234"))

    def test_overlapping_and_damaged_denials_remain_exclusions(self):
        for content, cve, accepted in (
            (b"\xa0No patch. No PoC or exploit for CVE-2022-25638.", CVE_A, set()),
            (b"No kn\xffwn public working PoC for CVE-2022-25638.", CVE_A, set()),
            (b"Simulation\xa0only, using a bundled mock server. Proof of concept for CVE-2019-1234.",
             "CVE-2019-1234", set()),
            (b"PoC for CVE-2022-2563. Dummy mode does not exploit CVE-2022-2563\xff8.",
             "CVE-2022-2563", {"CVE-2022-2563"}),
        ):
            with self.subTest(content=content):
                candidate = self.damaged_candidate(content, cve)
                self.assertEqual(update_cves.qualifying_repo_cves(candidate, int(cve.split("-")[1]), []),
                                 accepted)

    def test_marker_does_not_hide_a_clean_sibling_readme_path(self):
        path = f"src/\U00020000/{CVE_A}.py"
        content = b"a\xffb"
        blob = self.blob(content)
        candidate = repository(names=("src",))
        candidate["root"]["entries"].append({"name": "README.rst", "type": "blob"})
        candidate["readmeMd"].update(oid=blob["sha"], text=None, isTruncated=True)
        candidate["readmeRst"] = {"__typename": "Blob", "text": f"PoC {path}",
                                  "isBinary": False, "isTruncated": False}
        graphql = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "http_json", side_effect=[graphql, blob]), \
                redirect_stdout(io.StringIO()):
            hydration = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(hydration[4], {})
        self.assertNotIn("\U00020000", candidate["readmeMd"]["_invalid_utf8_markers"])
        self.assertEqual(update_cves.readme_source_path_cves(candidate), {CVE_A})
        discovered = repository(names=("src",))
        discovered["readmeMd"] = {"text": hydration[1][NAME]}
        self.assertEqual(update_cves.readme_source_path_cves(discovered), {CVE_A})

    def test_pending_review_and_snippet_regions_keep_full_word_boundaries(self):
        content = b"\xffexploit" + b" " * 343 + CVE_A.encode() + b"\n~~~\nGET / HTTP/1.1\n~~~"
        candidate = self.damaged_candidate(content, CVE_A)
        self.assertEqual(update_cves.readme_old_cve_candidates(candidate, 2024), set())
        self.assertFalse(update_cves.readme_has_poc_snippet(update_cves.readme_text(candidate),
                                                            CVE_A, "test/neutral"))
        candidate["readmeMd"]["text"] = "exploit" + " " * 343 + CVE_A + "\n~~~\nGET / HTTP/1.1\n~~~"
        candidate["readmeMd"].pop("_invalid_utf8_markers")
        self.assertEqual(update_cves.readme_old_cve_candidates(candidate, 2024), {CVE_A})

        content = b"PoC. \xff" + (b"exploit " + CVE_A.encode()).ljust(349) + b"\n~~~\nGET / HTTP/1.1\n~~~"
        candidate = self.damaged_candidate(content, CVE_A)
        self.assertFalse(update_cves.readme_has_poc_snippet(update_cves.readme_text(candidate),
                                                            CVE_A, "test/neutral"))
        candidate["readmeMd"]["text"] = f"PoC for {CVE_A}\n~~~\nGET / HTTP/1.1\n~~~"
        candidate["readmeMd"].pop("_invalid_utf8_markers")
        self.assertTrue(update_cves.readme_has_poc_snippet(update_cves.readme_text(candidate),
                                                            CVE_A, "test/neutral"))

    def test_actionable_snippets_build_one_context_index(self):
        readme = "PoC caption\n" + " " * 600 + (f"{CVE_A}\n~~~\nGET / HTTP/1.1\n~~~\n" * 100)
        with patch.object(update_cves, "readme_context_checker",
                          wraps=update_cves.readme_context_checker) as checker:
            self.assertFalse(update_cves.readme_has_poc_snippet(readme, CVE_A, "test/neutral"))
        checker.assert_called_once()

    def test_invalid_utf8_requires_original_usable_sparse_text(self):
        for content in (b"\xff", b"_\xff_", b"PoC\xff\xfe", b"PoC\xff\x00"):
            with self.subTest(content=content):
                blob = self.blob(content)
                with patch.object(update_cves, "http_json", return_value=blob):
                    with self.assertRaisesRegex(RuntimeError, "blob content is invalid"):
                        update_cves.GitHubClient("test").fetch_blob_text(NAME, blob["sha"])
        with redirect_stdout(io.StringIO()):
            short, _ = self.decode_blob(b"PoC\xff")
            boundary, _ = self.decode_blob("é".encode() * 198 + b"\xff\xfe")
        self.assertTrue(short.startswith("PoC"))
        self.assertEqual(len(boundary), 199)
        rejected = self.blob("é".encode() * 197 + b"\xff\xfe")
        with patch.object(update_cves, "http_json", return_value=rejected):
            with self.assertRaisesRegex(RuntimeError, "blob content is invalid"):
                update_cves.GitHubClient("test").fetch_blob_text(NAME, rejected["sha"])

    def test_blob_base64_requires_canonical_content(self):
        content = b"f"
        blob = self.blob(content)
        for encoded in ("Z\u00a0g==", "Zh==", "Zg== "):
            with self.subTest(encoded=encoded), patch.object(
                    update_cves, "http_json", return_value={**blob, "content": encoded}):
                with self.assertRaisesRegex(RuntimeError, "blob content is invalid"):
                    update_cves.GitHubClient("test").fetch_blob_text(NAME, blob["sha"])
        with patch.object(update_cves, "http_json", return_value={**blob, "content": "Zg=\r\n="}):
            self.assertEqual(update_cves.GitHubClient("test").fetch_blob_text(NAME, blob["sha"]),
                             ("f", None))

    def test_invalid_graphql_blob_fields_are_not_repaired(self):
        content = b"Proof of concept for CVE-2022-25638."
        blob = self.blob(content)
        for change in ("missing binary", "numeric binary", "missing truncation",
                       "numeric truncation", "missing text", "malformed text"):
            candidate = repository()
            candidate["readmeMd"].update(oid=blob["sha"], text=None, isTruncated=True)
            value = candidate["readmeMd"]
            if change == "missing binary":
                del value["isBinary"]
            elif change == "numeric binary":
                value["isBinary"] = 0
            elif change == "missing truncation":
                del value["isTruncated"]
            elif change == "numeric truncation":
                value["isTruncated"] = 1
            elif change == "missing text":
                del value["text"]
            else:
                value["text"] = []
            original = value.copy()
            graphql = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
            with self.subTest(change=change), patch.object(update_cves, "http_json",
                                                          return_value=graphql) as fetch:
                hydration = update_cves.GitHubClient("test").fetch_readmes([NAME])
            self.assertIn(NAME, hydration[4])
            self.assertEqual(value, original)
            fetch.assert_called_once()
        candidate = repository()
        candidate["readmeMd"].update(oid=blob["sha"], text=None, isTruncated=False)
        with patch.object(update_cves, "http_json", side_effect=[
                {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}, blob]) as fetch:
            hydration = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(hydration[4], {})
        self.assertEqual(hydration[1][NAME], content.decode())
        self.assertEqual(fetch.call_count, 2)

    def test_invalid_pinned_blob_is_an_explicit_repository_failure(self):
        content = b"Proof of concept for CVE-2022-25638."
        blob = self.blob(content)
        candidate = repository()
        candidate["readmeMd"].update(oid=blob["sha"], text=None, isTruncated=True)
        graphql = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
        invalid = [
            {**blob, "sha": "f" * 40},
            {**blob, "encoding": "utf-8"},
            {**blob, "content": "%%%"},
            {**blob, "size": len(content) + 1},
            {**blob, "content": base64.b64encode(b"tampered").decode(), "size": 8},
        ]
        for response in invalid:
            with self.subTest(response=response), patch.object(update_cves, "http_json",
                                                               side_effect=[graphql, response]):
                hydration = update_cves.GitHubClient("test").fetch_readmes([NAME])
            self.assertNotIn(NAME, hydration[1])
            self.assertIn("incomplete", hydration[4][NAME])
        non_utf8 = self.blob(b"\xff")
        candidate["readmeMd"]["oid"] = non_utf8["sha"]
        with patch.object(update_cves, "http_json", side_effect=[graphql, non_utf8]):
            hydration = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertIn("incomplete", hydration[4][NAME])

    def test_blob_budget_preserves_completed_sibling_and_defers_remainder(self):
        healthy = {**repository(), "nameWithOwner": "healthy/repo"}
        truncated = repository()
        truncated["readmeMd"].update(oid="b" * 40, isTruncated=True)
        later = {**repository(), "nameWithOwner": "later/repo"}
        graphql = {"data": {"repo0": healthy, "repo1": truncated, "repo2": later,
                            "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "http_json", side_effect=[
                graphql, update_cves.ReadmeBudgetExhausted("budget")]):
            hydration = update_cves.GitHubClient("test").fetch_readmes(["healthy/repo", NAME, "later/repo"])
        self.assertEqual(len(hydration), 6)
        self.assertEqual(hydration[1], {"healthy/repo": healthy["readmeMd"]["text"]})
        self.assertEqual(hydration[4], {})
        self.assertEqual(hydration[5], {NAME, "later/repo"})

    def test_blocked_blob_stops_shared_client_before_retry(self):
        client = update_cves.GitHubClient("test")
        denied = update_cves.error.HTTPError("url", 403, "forbidden", {}, None)
        with patch.object(update_cves, "http_json", side_effect=denied):
            with self.assertRaises(update_cves.error.HTTPError):
                client.fetch_blob_text(NAME, "a" * 40)
        self.assertTrue(client.stopped)
        with patch.object(update_cves.request, "urlopen") as fetch:
            with self.assertRaises(update_cves.GitHubRateLimitError):
                update_cves.http_json("https://api.github.com/graphql",
                                      should_stop=lambda: client.stopped)
        fetch.assert_not_called()

    def test_graphql_readme_permission_error_stops_shared_client(self):
        for data in ({"repo0": repository(), "rateLimit": {"remaining": 100}}, None):
            payload = {"errors": [{"type": "FORBIDDEN", "message": "permission denied"}]}
            if data is not None:
                payload["data"] = data
            client = update_cves.GitHubClient("test")
            with self.subTest(data=data is not None), patch.object(update_cves, "http_json", return_value=payload) as fetch:
                with self.assertRaises(update_cves.GitHubRequestBlockedError):
                    client.fetch_readmes([NAME])
            fetch.assert_called_once()
            self.assertTrue(client.stopped)

    def test_retrying_http_request_stops_when_peer_blocks(self):
        client = update_cves.GitHubClient("test")
        unavailable = update_cves.error.HTTPError("url", 503, "unavailable", {}, None)
        def block_peer(_delay):
            client.stopped = True
        with patch.object(update_cves.request, "urlopen", side_effect=unavailable) as fetch, \
                patch.object(update_cves.time, "sleep", side_effect=block_peer):
            with self.assertRaises(update_cves.GitHubRateLimitError):
                update_cves.http_json("https://api.github.com/graphql",
                                      should_stop=lambda: client.stopped)
        fetch.assert_called_once()

    def test_field_failure_isolated_from_healthy_sibling(self):
        healthy = {**repository(names=()), "nameWithOwner": "healthy/repo"}
        payload = {"data": {"repo0": {**repository(), "root": None},
                            "repo1": healthy, "rateLimit": {"remaining": 100}},
                   "errors": [{"path": ["repo0", "root"], "message": "tree unavailable"}]}
        with patch.object(update_cves, "http_json", return_value=payload):
            existing, readmes, roots, revisions, errors = update_cves.GitHubClient("test").fetch_readmes(
                [NAME, "healthy/repo"])
        self.assertEqual(existing, {NAME, "healthy/repo"})
        self.assertIn(NAME, errors)
        self.assertEqual(readmes["healthy/repo"], healthy["readmeMd"]["text"])
        self.assertEqual(roots["healthy/repo"], [{"name": "README.md", "type": "blob"}])
        self.assertEqual(revisions["healthy/repo"], SHA)

    def test_omitted_branch_or_readme_is_not_success(self):
        for missing in ("defaultBranchRef", "readmeMd"):
            candidate = repository()
            del candidate[missing]
            payload = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
            with self.subTest(missing=missing), patch.object(update_cves, "http_json", return_value=payload):
                existing, readmes, _, _, errors = update_cves.GitHubClient("test").fetch_readmes([NAME])
                self.assertEqual(existing, {NAME})
                self.assertNotIn(NAME, readmes)
                self.assertIn(NAME, errors)

        empty = {"nameWithOwner": NAME, "defaultBranchRef": None, "root": None,
                 **{field: None for field in update_cves.README_PATHS}}
        with patch.object(update_cves, "http_json", return_value={
                "data": {"repo0": empty, "rateLimit": {"remaining": 100}}}):
            existing, readmes, roots, revisions, errors = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(existing, {NAME})
        self.assertEqual(readmes, {})
        self.assertEqual(roots[NAME], [])
        self.assertIsNone(revisions[NAME])
        self.assertEqual(errors, {})

    def test_binary_readme_is_skipped_but_truncated_text_is_incomplete(self):
        candidate = repository()
        candidate["root"]["entries"].append({"name": "README.txt", "type": "blob"})
        candidate["readmeText"] = {"__typename": "Blob", "text": None,
                                    "isBinary": True, "isTruncated": True}
        payload = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "http_json", return_value=payload):
            existing, readmes, _, _, errors = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(existing, {NAME})
        self.assertEqual(readmes[NAME], candidate["readmeMd"]["text"])
        self.assertEqual(errors, {})

        candidate["readmeMd"]["isTruncated"] = True
        with patch.object(update_cves, "http_json", return_value=payload):
            _, readmes, _, _, errors = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertNotIn(NAME, readmes)
        self.assertIn("incomplete", errors[NAME])

    def test_readme_directory_alias_does_not_invalidate_markdown_sibling(self):
        candidate = repository()
        candidate["root"]["entries"].append({"name": "README", "type": "tree"})
        candidate["readmeBare"] = {"__typename": "Tree"}
        payload = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "http_json", return_value=payload):
            _, readmes, _, _, errors = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(readmes[NAME], candidate["readmeMd"]["text"])
        self.assertEqual(errors, {})

    def test_readme_field_without_matching_root_blob_is_incomplete(self):
        candidate = repository()
        candidate["root"]["entries"] = []
        payload = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "http_json", return_value=payload):
            _, readmes, _, _, errors = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(readmes, {})
        self.assertIn("incomplete", errors[NAME])

    def test_malformed_root_entry_type_is_per_repository_error(self):
        candidate = repository()
        candidate["root"]["entries"].append({"name": "bad", "type": []})
        payload = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "http_json", return_value=payload):
            _, readmes, _, _, errors = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(readmes, {})
        self.assertIn("root tree is invalid", errors[NAME])

    def test_field_errors_keep_type_message_and_field(self):
        candidate = repository()
        payload = {"data": {"repo0": candidate, "rateLimit": {"remaining": 100}},
                   "errors": [{"path": ["repo0", "root"], "type": "INTERNAL", "message": "tree unavailable"},
                              {"path": ["repo0", "readmeMd"], "type": "TIMEOUT", "message": "blob timeout"}]}
        with patch.object(update_cves, "http_json", return_value=payload):
            _, readmes, _, _, errors = update_cves.GitHubClient("test").fetch_readmes([NAME])
        self.assertEqual(readmes, {})
        self.assertIn("root", errors[NAME])
        self.assertIn("INTERNAL: tree unavailable", errors[NAME])
        self.assertIn("readmeMd", errors[NAME])
        self.assertIn("TIMEOUT: blob timeout", errors[NAME])

    def test_mixed_alias_error_keeps_other_repository_field_diagnostic(self):
        payload = {"data": {"repo0": {**repository(), "root": None},
                            "repo1": None, "rateLimit": {"remaining": 100}},
                   "errors": [{"path": ["repo0", "root"], "type": "INTERNAL", "message": "tree unavailable"},
                              {"path": ["repo1"], "type": "INTERNAL", "message": "repository lookup failed"}]}
        with patch.object(update_cves, "http_json", return_value=payload):
            with self.assertRaisesRegex(RuntimeError, "tree unavailable") as result:
                update_cves.GitHubClient("test").fetch_readmes([NAME, "other/repo"])
        self.assertIn("repository lookup failed", str(result.exception))

    def test_healthy_progress_survives_bad_sibling_then_checkpoint_recovers(self):
        end = datetime(2026, 12, 20, 7, tzinfo=timezone.utc)
        healthy_name = "healthy/repo"
        candidates = [repository(), {**repository(), "nameWithOwner": healthy_name,
                                     "url": f"https://github.com/{healthy_name}"}]
        processed: set[str] = set()

        def run(*, fail):
            failures, completed = [], []

            def hydrate(_client, batch):
                good = {name: "Research notes" for name in batch if name == healthy_name}
                bad = {name: "Research notes" for name in batch if name == NAME and not fail}
                readmes = good | bad
                return (set(batch), readmes, {name: [] for name in readmes},
                        {name: SHA for name in readmes},
                        {NAME: "GitHub README root unavailable"} if fail else {})

            with patch.object(update_cves, "search_readme_window", return_value=candidates), \
                    patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                    patch.object(update_cves, "attach_source_artifacts"), \
                    patch.object(update_cves.GitHubClient, "fetch_readmes", hydrate):
                update_cves.discover_github_pocs(
                    "test", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                    include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                    readme_processed=processed, readme_budget_seconds=360,
                    failures=failures, completed_readme_current=completed)
            return failures, completed

        failures, completed = run(fail=True)
        self.assertEqual(len(failures), 1)
        self.assertEqual(completed, [])
        self.assertEqual(processed, {f"{healthy_name}|2026-12-20T06:00:00Z"})
        failures, completed = run(fail=False)
        self.assertEqual(failures, [])
        self.assertEqual(completed, [end])
        self.assertEqual(processed, {f"{name}|2026-12-20T06:00:00Z" for name in (NAME, healthy_name)})

    def test_budget_deferred_sibling_keeps_window_incomplete_without_content_error(self):
        end = datetime(2026, 12, 20, 7, tzinfo=timezone.utc)
        healthy_name = "healthy/repo"
        candidates = [{**repository(), "nameWithOwner": healthy_name,
                       "url": f"https://github.com/{healthy_name}",
                       "pushedAt": "2026-12-20T06:30:00Z"}, repository()]
        processed, failures, completed = set(), [], []

        def hydrate(_client, batch):
            self.assertEqual(batch, [healthy_name, NAME])
            return (set(batch), {healthy_name: "Research notes"}, {healthy_name: []},
                    {healthy_name: SHA}, {}, {NAME})

        with patch.object(update_cves, "search_readme_window", return_value=candidates), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", hydrate):
            update_cves.discover_github_pocs(
                "test", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                readme_processed=processed, readme_budget_seconds=360,
                failures=failures, completed_readme_current=completed)
        self.assertEqual(failures, [])
        self.assertEqual(completed, [])
        self.assertEqual(processed, {f"{healthy_name}|2026-12-20T06:30:00Z"})


if __name__ == "__main__":
    unittest.main()
