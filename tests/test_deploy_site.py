"""Publication must include the writer's commit, even when another writer moves main."""

import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import deploy_site as deploy

A, B, C = (letter * 40 for letter in "abc")
REPO = "0xMarcio/pocindex"
PREFIX = f"repos/{REPO}"


def run(run_id=1, revision=A, attempt=1, status="completed", conclusion="success", event="workflow_dispatch"):
    return {"id": run_id, "head_sha": revision, "head_branch": "main", "event": event,
            "path": ".github/workflows/site.yml", "run_attempt": attempt, "status": status,
            "conclusion": conclusion}


def jobs(outcome="published", attempt=1):
    return [
        {"id": 10, "name": "build", "run_attempt": attempt, "conclusion": "success",
         "steps": [{"name": deploy.BUILD_GUARD_STEP, "conclusion": "success"}]},
        {"id": 11, "name": "deploy", "run_attempt": attempt,
         "conclusion": {"published": "success", "superseded": "skipped", "late": "failure"}[outcome],
         "steps": [] if outcome == "superseded" else [
                   {"name": deploy.BUILD_GUARD_STEP, "conclusion": "success"},
                   {"name": deploy.GUARD_STEP, "conclusion": "failure" if outcome == "late" else "skipped"},
                   {"name": deploy.DEPLOY_STEP, "conclusion": "success" if outcome == "published" else "skipped"}]},
    ]


class Clock:
    def __init__(self):
        self.now, self.waits = 0, []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.waits.append(seconds)
        self.now += seconds


class FakeAPI:
    root, repository = PREFIX, REPO

    def __init__(self, budget, revisions=(A,), builds=None, latest=None):
        self.budget = budget
        self.revisions = list(revisions)
        self.builds = builds or [(run(), jobs())]
        self.latest = latest or []
        self.calls, self.dispatched, self.polls = [], 0, 0
        self.compare_status = "ahead"
        self.job_reads = 0

    def __call__(self, path, method="GET", fields=None):
        self.budget.remaining()
        self.calls.append((path, method, fields))
        if path == f"{PREFIX}/git/ref/heads/main":
            value = self.revisions.pop(0) if len(self.revisions) > 1 else self.revisions[0]
            return {"object": {"sha": value}}
        if path.startswith(f"{PREFIX}/compare/"):
            return {"status": self.compare_status}
        if path == f"{PREFIX}/actions/workflows/site.yml/runs?branch=main&per_page=1":
            return {"workflow_runs": copy.deepcopy(self.latest)}
        if path == f"{PREFIX}/actions/workflows/site.yml/dispatches":
            assert method == "POST" and fields == {"ref": "main", "return_run_details": True}
            self.dispatched += 1
            return {"workflow_run_id": self.builds[self.dispatched - 1][0]["id"]}
        for record, listing in self.builds:
            if path == f"{PREFIX}/actions/runs/{record['id']}":
                self.polls += 1
                return copy.deepcopy(record)
            if path == f"{PREFIX}/actions/runs/{record['id']}/attempts/{record['run_attempt']}/jobs?per_page=100&page=1":
                self.job_reads += 1
                return {"total_count": len(listing), "jobs": copy.deepcopy(listing)}
        raise AssertionError((path, method, fields))


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.budget = deploy.Budget(clock=self.clock, sleep=self.clock.sleep)

    def publish(self, api, **kwargs):
        with redirect_stdout(io.StringIO()):
            return deploy.publish(api, self.budget, A, **kwargs)

    def test_unchanged_main_publishes_exact_dispatched_run(self):
        api = FakeAPI(self.budget)
        self.assertEqual(self.publish(api), {"run_id": 1, "sha": A, "superseded": 0})
        self.assertEqual(api.dispatched, 1)

    def test_invalid_dispatch_acknowledgement_never_dispatches_again(self):
        for acknowledgement in (None, {}, {"workflow_run_id": True}, {"workflow_run_id": "1"},
                                {"workflow_run_id": 0}):
            api = FakeAPI(self.budget)
            original = api.__call__

            def request(path, method="GET", fields=None):
                result = original(path, method, fields)
                return acknowledgement if method == "POST" else result

            with self.subTest(acknowledgement=acknowledgement), \
                    mock.patch.object(FakeAPI, "__call__", side_effect=request), \
                    self.assertRaisesRegex(ValueError, "no exact run ID"):
                self.publish(api)
            self.assertEqual(api.dispatched, 1)

    def test_main_advances_before_and_during_dispatch(self):
        api = FakeAPI(self.budget, revisions=(B,), builds=[(run(revision=C), jobs())])
        self.assertEqual(self.publish(api)["sha"], C)
        comparisons = [path for path, _, _ in api.calls if "/compare/" in path]
        self.assertEqual(comparisons, [f"{PREFIX}/compare/{A}...{B}",
                                      f"{PREFIX}/compare/{A}...{C}", f"{PREFIX}/compare/{B}...{C}"])

    def test_skipped_and_late_superseded_builds_follow_descendants(self):
        for outcome in ("superseded", "late"):
            with self.subTest(outcome=outcome):
                api = FakeAPI(self.budget, revisions=(A, B, B, C, C), builds=[
                    (run(conclusion="failure" if outcome == "late" else "success"), jobs(outcome)),
                    (run(2, B), jobs("superseded")), (run(3, C), jobs()),
                ])
                self.assertEqual(self.publish(api), {"run_id": 3, "sha": C, "superseded": 2})
                self.assertEqual(api.dispatched, 3)
                self.assertIn((f"{PREFIX}/compare/{B}...{C}", "GET", None), api.calls)

    def test_advance_after_publication_does_not_invalidate_success(self):
        api = FakeAPI(self.budget, revisions=(A, B))
        self.assertEqual(self.publish(api)["sha"], A)
        self.assertEqual(api.revisions, [B])

    def test_current_main_already_published_is_reused(self):
        record = run(revision=B, event="push")
        api = FakeAPI(self.budget, revisions=(B,), builds=[(record, jobs())], latest=[record])
        self.assertEqual(self.publish(api)["sha"], B)
        self.assertEqual(api.dispatched, 0)

    def test_successful_skipped_run_is_not_reused(self):
        previous = run(8)
        api = FakeAPI(self.budget, builds=[(run(), jobs()), (previous, jobs("superseded"))], latest=[previous])
        self.assertEqual(self.publish(api)["run_id"], 1)
        self.assertEqual(api.dispatched, 1)

    def test_reset_divergence_and_unknown_compare_status_fail(self):
        for status in ("behind", "diverged", "unknown", None):
            api = FakeAPI(self.budget, revisions=(B,))
            api.compare_status = status
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, "does not contain"):
                self.publish(api)
            self.assertEqual(api.dispatched, 0)

    def test_skipped_publication_requires_a_newer_descendant(self):
        api = FakeAPI(self.budget, builds=[(run(), jobs("superseded"))])
        with self.assertRaisesRegex(ValueError, "without a newer"):
            self.publish(api)

    def test_real_failures_cannot_be_excused_by_main_advancing(self):
        for failed_step in (deploy.BUILD_GUARD_STEP, deploy.DEPLOY_STEP):
            listing = jobs("late")
            listing[1]["steps"] = [{"name": failed_step, "conclusion": "failure"}]
            api = FakeAPI(self.budget, revisions=(A, B), builds=[(run(conclusion="failure"), listing)])
            with self.subTest(step=failed_step), self.assertRaisesRegex(RuntimeError, "publication not verified"):
                self.publish(api)
            self.assertEqual(api.dispatched, 1)

    def test_cancelled_and_unknown_run_status_fail(self):
        api = FakeAPI(self.budget, builds=[(run(conclusion="cancelled"), jobs())])
        with self.assertRaisesRegex(RuntimeError, "ended cancelled"):
            self.publish(api)
        api = FakeAPI(self.budget, builds=[(run(status="mystery"), jobs())])
        with self.assertRaisesRegex(ValueError, "Unknown Pages run status"):
            self.publish(api)

    def test_green_job_without_successful_deploy_step_fails(self):
        for steps in ([], [{"name": deploy.DEPLOY_STEP, "conclusion": "skipped"}]):
            listing = jobs()
            listing[1]["steps"] = steps
            api = FakeAPI(self.budget, builds=[(run(), listing)])
            with self.subTest(steps=steps), self.assertRaisesRegex(RuntimeError, "publication not verified"):
                self.publish(api)

    def test_run_identity_and_dispatch_event_are_verified(self):
        for changed in ({"path": "other.yml"}, {"head_branch": "other"}, {"event": "push"},
                        {"head_sha": "bad"}, {"run_attempt": 0}):
            api = FakeAPI(self.budget, builds=[({**run(), **changed}, jobs())])
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.publish(api)
        for invalid_id in (2, True, 0, "1"):
            with self.subTest(id=invalid_id), self.assertRaisesRegex(ValueError, "Invalid Pages run identity"):
                deploy.validate_run({**run(), "id": invalid_id}, 1)

    def test_only_initial_acknowledged_run_lookup_retries_not_found(self):
        for failures in (2, 4):
            self.clock.waits = []
            api = FakeAPI(self.budget)
            original = api.__call__
            missing = []

            def request(path, method="GET", fields=None):
                if path == f"{PREFIX}/actions/runs/1" and len(missing) < failures:
                    missing.append(path)
                    raise deploy.APIError("HTTP 404", 404)
                return original(path, method, fields)

            with self.subTest(failures=failures), mock.patch.object(FakeAPI, "__call__", side_effect=request):
                if failures == 2:
                    self.assertEqual(self.publish(api)["sha"], A)
                else:
                    with self.assertRaisesRegex(deploy.APIError, "HTTP 404"):
                        self.publish(api)
            self.assertEqual(len(missing), failures)
            self.assertEqual(api.dispatched, 1)
            self.assertEqual(self.clock.waits, [10] * min(failures, 3))

        for dispatched, initially_visible, status in ((False, False, 404), (True, True, 404),
                                                      (True, False, 403)):
            responses = [run(status="queued")] if initially_visible else []
            responses.append(deploy.APIError(f"HTTP {status}", status))
            api = mock.Mock(side_effect=responses)
            api.root = PREFIX
            with self.subTest(dispatched=dispatched, status=status), \
                    self.assertRaisesRegex(deploy.APIError, f"HTTP {status}"):
                deploy.wait_for_publication(api, self.budget, 1, A, A, dispatched=dispatched)
            self.assertEqual(api.call_count, len(responses))

    def test_job_listing_can_lag_completion(self):
        api = FakeAPI(self.budget)
        original = api.__call__
        def request(path, method="GET", fields=None):
            result = original(path, method, fields)
            if "/jobs?" in path and api.job_reads == 1:
                result["jobs"][1]["steps"] = []
            return result
        with mock.patch.object(FakeAPI, "__call__", side_effect=request):
            self.assertEqual(self.publish(api)["sha"], A)
        self.assertEqual(self.clock.waits, [10])

    def test_incomplete_job_listing_recovers(self):
        api = FakeAPI(self.budget)
        original = api.__call__
        def request(path, method="GET", fields=None):
            result = original(path, method, fields)
            if "/jobs?" in path and api.job_reads == 1:
                result["jobs"] = []
            return result
        with mock.patch.object(FakeAPI, "__call__", side_effect=request):
            self.assertEqual(self.publish(api)["sha"], A)
        self.assertEqual(self.clock.waits, [10])

    def test_attempt_change_does_not_accept_old_jobs(self):
        api = FakeAPI(self.budget)
        original = api.__call__
        def request(path, method="GET", fields=None):
            result = original(path, method, fields)
            if path == f"{PREFIX}/actions/runs/1" and api.polls == 2:
                api.builds = [(run(attempt=2), jobs(attempt=2))]
                return run(attempt=2, status="in_progress", conclusion=None)
            return result
        with mock.patch.object(FakeAPI, "__call__", side_effect=request):
            self.assertEqual(self.publish(api)["sha"], A)
        self.assertTrue(any("/attempts/2/jobs?" in path for path, _, _ in api.calls))

    def test_jobs_paginate_and_reject_duplicates_or_wrong_attempts(self):
        listing = [{"id": i, "name": "other", "run_attempt": 1} for i in range(1, 101)] + jobs()
        listing[-2]["id"], listing[-1]["id"] = 101, 102
        def request(path):
            page = int(path.rsplit("=", 1)[1])
            return {"total_count": len(listing), "jobs": listing[(page - 1) * 100:page * 100]}
        request.root = PREFIX
        self.assertEqual(len(deploy.jobs_for(request, self.budget, run())), 102)
        listing[-1]["run_attempt"] = 2
        with self.assertRaisesRegex(ValueError, "attempt listing"):
            deploy.jobs_for(request, self.budget, run())
        listing[-1].update(run_attempt=1, id=1)
        with self.assertRaisesRegex(ValueError, "attempt listing"):
            deploy.jobs_for(request, self.budget, run())

    def test_polling_does_not_repeat_immutable_ancestry_checks(self):
        api = FakeAPI(self.budget, revisions=(B,), builds=[(run(revision=B), jobs())])
        original = api.__call__
        def request(path, method="GET", fields=None):
            result = original(path, method, fields)
            if path == f"{PREFIX}/actions/runs/1" and api.polls < 4:
                result.update(status="in_progress", conclusion=None)
            return result
        with mock.patch.object(FakeAPI, "__call__", side_effect=request):
            self.assertEqual(self.publish(api)["sha"], B)
        self.assertEqual(sum("/compare/" in path for path, _, _ in api.calls), 2)

    def test_deadline_and_build_cap_fail(self):
        self.clock.now = self.budget.deadline
        api = FakeAPI(self.budget)
        with self.assertRaises(TimeoutError):
            self.publish(api)
        self.clock.now = 0
        api = FakeAPI(self.budget, revisions=(A, B), builds=[(run(), jobs("superseded"))])
        with self.assertRaisesRegex(RuntimeError, "exceeded 1 builds"):
            self.publish(api, max_builds=1)
        api = FakeAPI(self.budget, builds=[(run(status="queued", conclusion=None), jobs())])
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(TimeoutError):
            deploy.publish(api, self.budget, A, poll_interval=5000)
        self.assertIn(f"Waiting for Pages run 1: https://github.com/{REPO}/actions/runs/1", output.getvalue())


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.budget = deploy.Budget(180, clock=self.clock, sleep=self.clock.sleep)

    def response(self, status, payload=None, headers=""):
        return subprocess.CompletedProcess([], 0 if status < 400 else 1,
            f"HTTP/2.0 {status} Status\n{headers}\n" + json.dumps(payload or {}), "")

    def api(self, responses):
        self.runner = mock.Mock(side_effect=responses)
        return deploy.GitHub(REPO, self.budget, run=self.runner, wall_clock=lambda: 1000)

    def test_502_and_transport_errors_recover_on_reads_only(self):
        for first in (self.response(502), subprocess.TimeoutExpired("gh", 30),
                      subprocess.CompletedProcess([], 1, "", "error connecting")):
            api = self.api([first, self.response(200, {"ok": True})])
            self.assertEqual(api(f"{PREFIX}/test"), {"ok": True})
            self.assertIn("--include", self.runner.call_args.args[0])
            self.assertLessEqual(self.runner.call_args.kwargs["timeout"], 30)

    def test_permanent_errors_and_dispatch_are_not_retried(self):
        for status, method in ((403, "GET"), (404, "GET"), (502, "POST")):
            api = self.api([self.response(status)])
            with self.subTest(status=status, method=method), self.assertRaises(RuntimeError):
                api(f"{PREFIX}/test", method, {"ref": "main"} if method == "POST" else None)
            self.assertEqual(self.runner.call_count, 1)
        api = self.api([subprocess.TimeoutExpired("gh", 30)])
        with self.assertRaises(RuntimeError):
            api(f"{PREFIX}/test", "POST", {"ref": "main"})
        self.assertEqual(self.runner.call_count, 1)

    def test_authentication_errors_fail_immediately_with_the_cause(self):
        api = self.api([subprocess.CompletedProcess([], 4, "", "Run gh\n  auth login\n")])
        with self.assertRaisesRegex(deploy.APIError, "Run gh auth login"):
            api(f"{PREFIX}/test")
        self.assertEqual(self.runner.call_count, 1)
        api = self.api([subprocess.TimeoutExpired("gh", 30)] * 4)
        with self.assertRaisesRegex(deploy.APIError, "request timed out"):
            api(f"{PREFIX}/test")

    def test_rate_limits_use_retry_after_reset_or_secondary_delay(self):
        for status, headers, delay in (
            (429, "Retry-After: 12\n", 12),
            (403, "X-RateLimit-Remaining: 0\nX-RateLimit-Reset: 1030\n", 30),
            (429, "", 60),
            (403, "Retry-After: Thu, 01 Jan 1970 00:17:00 GMT\n", 20),
            (503, "Retry-After: 15\n", 15),
        ):
            with self.subTest(status=status, headers=headers):
                self.clock.now, self.clock.waits = 0, []
                api = self.api([self.response(status, headers=headers), self.response(200, {"ok": 1})])
                self.assertEqual(api(f"{PREFIX}/test"), {"ok": 1})
                self.assertEqual(self.clock.waits, [delay])
        api = self.api([self.response(429, headers="Retry-After: 1000\n")])
        with self.assertRaises(TimeoutError):
            api(f"{PREFIX}/test")
        self.assertEqual(self.runner.call_count, 1)

    def test_invalid_success_response_and_exhausted_retries_fail(self):
        api = self.api([subprocess.CompletedProcess([], 0, "{}", "")])
        with self.assertRaises(RuntimeError):
            api(f"{PREFIX}/test")
        api = self.api([self.response(503)] * 4)
        with self.assertRaises(RuntimeError):
            api(f"{PREFIX}/test")
        self.assertEqual(self.runner.call_count, 4)


class EntrypointTests(unittest.TestCase):
    def test_coordinator_records_publication_and_keeps_real_failures_distinct(self):
        for failure in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                summary = Path(directory) / "summary"
                output = io.StringIO()
                api = FakeAPI(deploy.Budget())
                if failure:
                    api.builds = [(run(conclusion="failure"), jobs())]
                with mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": REPO,
                                                   "GITHUB_STEP_SUMMARY": str(summary)}, clear=True), \
                        mock.patch.object(deploy, "GitHub", return_value=api), \
                        mock.patch.object(deploy.subprocess, "check_output", return_value=A + "\n"), \
                        mock.patch.object(deploy.Budget, "pause"), redirect_stdout(output):
                    result = deploy.main([])
                self.assertEqual(result, int(failure))
                if failure:
                    self.assertFalse(summary.exists())
                    self.assertIn("title=Pages publication failed", output.getvalue())
                    self.assertNotIn("title=Pages deployment superseded", output.getvalue())
                    self.assertNotIn("title=Stale Pages build", output.getvalue())
                else:
                    self.assertIn(f"/commit/{A}", summary.read_text())
                    self.assertIn("/actions/runs/1", summary.read_text())
                    self.assertIn("Superseded builds: 0", summary.read_text())

    def execute(self, payload, *args, target=A):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copyfile(ROOT / "scripts/deploy_site.py", root / "deploy_site.py")
            gh = root / "gh"
            response = "HTTP/2.0 200 OK\nContent-Type: application/json\n\n" + json.dumps(payload)
            gh.write_text(f"#!{sys.executable}\nprint({response!r})\n")
            gh.chmod(0o755)
            output, summary = root / "output", root / "summary"
            env = {"PATH": f"{root}{os.pathsep}{os.defpath}", "GITHUB_REPOSITORY": REPO,
                   "GITHUB_SHA": target, "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)}
            result = subprocess.run([sys.executable, str(root / "deploy_site.py"), *args],
                                    cwd=root, env=env, text=True, capture_output=True, timeout=10)
            return result, output.read_text() if output.exists() else "", summary.exists()

    def test_isolated_guard_validates_revisions_and_writes_only_truthful_outputs(self):
        for main in (A, B):
            result, output, summarized = self.execute({"object": {"sha": main}}, "--check-current")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output, f"superseded={str(main != A).lower()}\n")
            self.assertFalse(summarized)
        for payload in ({}, {"object": None}, {"object": {"sha": ""}}, {"object": {"sha": "g" * 40}}):
            result, output, _ = self.execute(payload, "--check-current")
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(output, "")
            self.assertIn("title=Pages publication failed", result.stdout)
            self.assertNotIn("title=Pages deployment superseded", result.stdout)
            self.assertNotIn("title=Stale Pages build", result.stdout)
        result, output, _ = self.execute({"object": {"sha": A}}, "--check-current", target="")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(output, "")

    def test_workflow_gates_and_evidence_names_stay_wired(self):
        source = (ROOT / ".github/workflows/site.yml").read_text()
        build, publish = source.split("\n  build:\n", 1)[1].split("\n  deploy:\n", 1)
        self.assertIn("superseded: ${{ steps.publication.outputs.superseded }}", build)
        self.assertIn("needs.build.outputs.superseded != 'true'", publish)
        self.assertIn("ref: ${{ github.sha }}", publish)
        self.assertIn("sparse-checkout: scripts/deploy_site.py", publish)
        for job in (build, publish):
            self.assertIn(f"- name: {deploy.BUILD_GUARD_STEP}\n        id: publication", job)
            self.assertIn("python3 scripts/deploy_site.py --check-current", job)
        rejection = publish.split(f"- name: {deploy.GUARD_STEP}\n", 1)[1].split(f"- name: {deploy.DEPLOY_STEP}", 1)[0]
        self.assertIn("if: steps.publication.outputs.superseded == 'true'", rejection)
        script = rejection.split("        run: |\n", 1)[1]
        result = subprocess.run(["bash", "-e", "-c", script], text=True, capture_output=True,
                                env={"PATH": os.defpath}, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertIn("title=Stale Pages build", result.stdout)
        verify = source.split("\n  verify:\n", 1)[1].split("\n  build:\n", 1)[0]
        self.assertLess(verify.index("/usr/bin/python3"), verify.index("actions/setup-python"))
        action = (ROOT / ".github/actions/deploy-site/action.yml").read_text()
        self.assertIn("run: python3 scripts/deploy_site.py", action)
        self.assertNotIn("target_sha:", action)
        name = (ROOT / ".github/workflows/hot_cves.yml").read_text().splitlines()[0].removeprefix("name: ")
        monitor = (ROOT / ".github/workflows/monitor_freshness.yml").read_text()
        self.assertIn(f"'{name}'", monitor)
        self.assertIn("'Hot CVEs List'", monitor)


if __name__ == "__main__":
    unittest.main()
