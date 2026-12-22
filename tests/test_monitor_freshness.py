"""Exercise freshness decisions and notification ownership without live writes."""

import importlib.util
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import monitor_freshness as monitor

NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


def feed(refreshed, generated="2026-12-20T11:00:00Z"):
    return {"generated": generated, "refreshed": refreshed, "total_cves": 100,
            "with_pocs": 40, "items": [], "landed": []}


class IssueAPI:
    def __init__(self, *, later_page=False, uncertain=False):
        self.issues = []
        self.later_page = later_page
        self.uncertain = uncertain
        self.posts = 0
        self.patches = 0

    def __call__(self, path, method="GET", fields=None):
        if method == "POST":
            self.posts += 1
            row = {"number": 50, "body": fields["body"], "state": "open",
                   "user": {"id": monitor.BOT_ID}}
            self.issues.append(row)
            if self.uncertain:
                raise TimeoutError("reply lost")
            return row
        if method == "PATCH":
            self.patches += 1
            for row in self.issues:
                if row["number"] == 50:
                    row["state"] = "closed"
            return {"state": "closed"}
        if "/issues?" in path:
            query = parse_qs(path.split("?", 1)[1])
            assert query["state"] == ["all"]
            assert query["creator"] == ["github-actions[bot]"]
            assert query["sort"] == ["created"]
            assert query["direction"] == ["asc"]
            page = int(query["page"][0])
            filler = [{"number": number, "body": "", "user": {"id": 1}}
                      for number in range(100)]
            if self.later_page and page == 1:
                return filler
            return self.issues if page == (2 if self.later_page else 1) else []
        raise AssertionError(path)


class FreshnessTests(unittest.TestCase):
    def test_exact_three_hours_is_fresh_and_one_second_later_is_stale(self):
        edge = (NOW - timedelta(hours=3)).isoformat()
        self.assertEqual(monitor.deployed_refresh(feed(edge), NOW), NOW - timedelta(hours=3))
        self.assertEqual(NOW - monitor.deployed_refresh(feed(edge), NOW), timedelta(hours=3))
        older = (NOW - timedelta(hours=3, seconds=1)).isoformat()
        self.assertGreater(NOW - monitor.deployed_refresh(feed(older), NOW), timedelta(hours=3))

    def test_missing_invalid_and_future_markers_are_unknown(self):
        for value in (None, "2026-12-20", "2026-02-30T10:00:00Z", "2026-12-20T12:00:01Z",
                      "2026-12-20T11:00:00", "2026-12-20T10:00:00+24:00",
                      "0001-01-01T00:00:00+01:00"):
            with self.subTest(value=value):
                self.assertIsNone(monitor.deployed_refresh(feed(value), NOW))
        self.assertIsNone(monitor.deployed_refresh(feed("2026-12-20T11:00:01Z"), NOW))
        self.assertIsNone(monitor.deployed_refresh(feed("2026-12-20T11:00:00Z",
                                                       generated="2026-12-20T12:00:01Z"), NOW))
        self.assertIsNone(monitor.deployed_refresh({**feed("2026-12-20T10:00:00Z"),
                                                    "with_pocs": 101}, NOW))

    def test_only_a_current_verified_deployment_with_consistent_main_is_fresh(self):
        deployed = NOW - timedelta(hours=3)
        hourly = {"latest": {"id": 1, "status": "completed"}, "job": {"id": 3}}
        site = {"generated": NOW - timedelta(hours=2),
                "last_success": {"run_id": 2, "completed_at": (NOW - timedelta(minutes=2)).isoformat()}}
        self.assertTrue(monitor.is_fresh(deployed, deployed, hourly, site, [], NOW))
        self.assertFalse(monitor.is_fresh(deployed - timedelta(seconds=1), deployed, hourly, site, [], NOW))
        self.assertFalse(monitor.is_fresh(deployed, deployed - timedelta(seconds=1), hourly, site, [], NOW))
        self.assertFalse(monitor.is_fresh(deployed, deployed, hourly, {"last_success": None}, [], NOW))
        self.assertFalse(monitor.is_fresh(deployed, deployed, hourly, site, ["API unavailable"], NOW))
        self.assertFalse(monitor.is_fresh(deployed, deployed, {**hourly, "job": None}, site, [], NOW))
        self.assertFalse(monitor.is_fresh(deployed, deployed,
                                          {**hourly, "latest": {"id": 1}}, site, [], NOW))
        self.assertFalse(monitor.is_fresh(deployed, deployed, hourly,
                                          {**site, "latest": {"conclusion": "success"}}, [], NOW))
        self.assertFalse(monitor.is_fresh(deployed, deployed, hourly,
                                          {**site, "latest": {"status": "unknown"}}, [], NOW))
        self.assertFalse(monitor.is_fresh(deployed, deployed, hourly,
                                          {**site, "last_success": {"completed_at": (NOW - timedelta(hours=4)).isoformat()}}, [], NOW))

    def test_site_rerun_keeps_earlier_success_and_reports_stale_rejection(self):
        recent = {"id": 20, "run_attempt": 2, "status": "completed",
                  "updated_at": "2026-12-20T11:00:00Z", "head_sha": "b" * 40}
        def api(path, method="GET", fields=None):
            if "site.yml/runs" in path:
                return {"workflow_runs": [recent]}
            if "runs/20/jobs" in path:
                rows = [
                    {"id": 21, "name": "build", "run_attempt": 1, "conclusion": "success"},
                    {"id": 23, "name": "deploy", "run_attempt": 1,
                     "conclusion": "success", "completed_at": "2026-12-20T09:00:00Z",
                     "steps": [{"name": "Deploy to GitHub Pages", "conclusion": "success"}]},
                    {"id": 22, "name": "deploy", "run_attempt": 2, "conclusion": "failure"}]
                return {"jobs": rows if "filter=all" in path else rows[-1:]}
            if "check-runs/22/annotations" in path:
                return [{"title": "Stale Pages build", "annotation_level": "failure"}]
            if path.endswith("/actions/runs/20"):
                return recent
            raise AssertionError(path)
        result = monitor.run_evidence("site.yml", "deploy", "Stale Pages build", api)
        self.assertEqual(result["job"]["id"], 22)
        self.assertEqual(result["build"]["id"], 21)
        self.assertTrue(result["superseded"])
        self.assertEqual(result["last_success"]["run_id"], 20)
        self.assertEqual(result["last_success"]["attempt"], 1)

    def test_queued_latest_does_not_hide_older_running_worker(self):
        queued = {"id": 2, "run_attempt": 1, "status": "queued", "updated_at": "2026-12-20T12:00:00Z"}
        running = {"id": 1, "run_attempt": 1, "status": "in_progress",
                   "updated_at": "2026-12-20T11:00:00Z"}
        def api(path, method="GET", fields=None):
            if "hot_cves.yml/runs" in path:
                return {"workflow_runs": [queued, running]}
            if "runs/2/jobs" in path:
                return {"jobs": []}
            if "runs/1/jobs" in path:
                return {"jobs": [{"id": 100, "name": "ScheduledRun", "run_attempt": 1,
                                  "status": "in_progress", "started_at": "2026-12-20T10:00:00Z"}]}
            if path.endswith("/actions/runs/2"):
                return queued
            if path.endswith("/actions/runs/1"):
                return running
            raise AssertionError(path)
        result = monitor.run_evidence("hot_cves.yml", "ScheduledRun", "Pages deployment superseded", api)
        self.assertIn("no job start", monitor.format_run(result, NOW))
        self.assertEqual(len(result["outstanding"]), 2)
        self.assertIn("over 90m", monitor.format_run(result["outstanding"][1], NOW))

    def test_notice_cannot_excuse_failure_and_skipped_publication_is_not_success(self):
        run = {"id": 20, "run_attempt": 1, "status": "completed",
               "updated_at": "2026-12-20T11:00:00Z", "head_sha": "b" * 40}
        job = {"id": 21, "name": "deploy", "run_attempt": 1, "status": "completed",
               "conclusion": "failure", "completed_at": "2026-12-20T11:00:00Z",
               "steps": [{"name": "Deploy to GitHub Pages", "conclusion": "skipped"}]}

        def api(path):
            if "site.yml/runs" in path:
                return {"workflow_runs": [run]}
            if "runs/20/jobs" in path:
                return {"jobs": [job]}
            if "check-runs/21/annotations" in path:
                return [{"title": "Stale Pages build", "annotation_level": "notice"}]
            if path.endswith("/actions/runs/20"):
                return run
            raise AssertionError(path)

        result = monitor.run_evidence("site.yml", "deploy", "Stale Pages build", api)
        self.assertFalse(result["superseded"])
        self.assertIsNone(result["last_success"])
        job["conclusion"] = "success"
        result = monitor.run_evidence("site.yml", "deploy", "Stale Pages build", api)
        self.assertIsNone(result["last_success"])
        job["steps"][0]["conclusion"] = "success"
        result = monitor.run_evidence("site.yml", "deploy", "Stale Pages build", api)
        self.assertEqual(result["last_success"]["run_id"], 20)

    def test_hourly_deployment_failure_and_deployment_only_retry_keep_writer_evidence(self):
        run = {"id": 80, "run_attempt": 2, "status": "completed",
               "updated_at": "2026-12-20T11:59:00Z"}
        writer = {"id": 81, "name": "ScheduledRun", "run_attempt": 1,
                  "status": "completed", "conclusion": "success"}
        deployment = {"id": 82, "name": "deploy / deploy", "run_attempt": 2,
                      "status": "completed", "conclusion": "success"}

        def api(path):
            if "hot_cves.yml/runs" in path:
                return {"workflow_runs": [run] if "created=2026-12-20" in path else []}
            if "runs/80/jobs" in path:
                return {"jobs": [writer, deployment]}
            if "check-runs/82/annotations" in path:
                return []
            if path.endswith("/actions/runs/80"):
                return run
            raise AssertionError(path)

        result = monitor.run_evidence("hot_cves.yml", "ScheduledRun",
                                      "Pages deployment superseded", api, now=NOW)
        self.assertEqual(result["writer"], writer)
        self.assertEqual(result["deployment"], deployment)
        self.assertEqual(result["job"], deployment)
        self.assertIn("writer success, deployment success", monitor.format_run(result, NOW))
        deployed = NOW - timedelta(minutes=10)
        site = {"generated": NOW - timedelta(minutes=8),
                "last_success": {"completed_at": (NOW - timedelta(minutes=2)).isoformat()}}
        self.assertTrue(monitor.is_fresh(deployed, deployed, result, site, [], NOW))
        deployment["conclusion"] = "failure"
        result = monitor.run_evidence("hot_cves.yml", "ScheduledRun",
                                      "Pages deployment superseded", api, now=NOW)
        self.assertFalse(monitor.is_fresh(deployed, deployed, result, site, [], NOW))
        self.assertIn("writer success, deployment failure", monitor.format_run(result, NOW))
        result["superseded"] = True
        self.assertTrue(monitor.is_fresh(deployed, deployed, result, site, [], NOW))
        deployment["status"] = "in_progress"
        deployment["conclusion"] = None
        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            monitor.run_evidence("hot_cves.yml", "ScheduledRun",
                                 "Pages deployment superseded", api, now=NOW)

    def test_completed_retry_without_current_jobs_cannot_borrow_old_writer(self):
        run = {"id": 80, "run_attempt": 2, "status": "completed",
               "updated_at": "2026-12-20T11:59:00Z"}
        writer = {"id": 81, "name": "ScheduledRun", "run_attempt": 1,
                  "status": "completed", "conclusion": "success"}

        def api(path):
            if "hot_cves.yml/runs" in path:
                return {"workflow_runs": [run] if "created=2026-12-20" in path else []}
            if "runs/80/jobs" in path:
                return {"jobs": [writer]}
            if path.endswith("/actions/runs/80"):
                return run
            raise AssertionError(path)

        result = monitor.run_evidence("hot_cves.yml", "ScheduledRun",
                                      "Pages deployment superseded", api, now=NOW)
        self.assertIsNone(result["writer"])
        self.assertIsNone(result["deployment"])
        self.assertIsNone(result["job"])
        self.assertIn("missing job", monitor.format_run(result, NOW))

    def test_older_outstanding_hourly_deployment_is_reported_as_running(self):
        queued = {"id": 90, "run_attempt": 1, "status": "queued",
                  "updated_at": "2026-12-20T12:00:00Z"}
        older = {"id": 80, "run_attempt": 1, "status": "in_progress",
                 "updated_at": "2026-12-20T11:00:00Z"}
        writer = {"id": 81, "name": "ScheduledRun", "run_attempt": 1,
                  "status": "completed", "conclusion": "success"}
        deployment = {"id": 82, "name": "deploy / deploy", "run_attempt": 1,
                      "status": "in_progress", "started_at": "2026-12-20T10:00:00Z"}

        def api(path):
            if "hot_cves.yml/runs" in path:
                return {"workflow_runs": [queued, older] if "created=2026-12-20" in path else
                        [queued] if "status=queued" in path else
                        [older] if "status=in_progress" in path else []}
            if "runs/90/jobs" in path:
                return {"jobs": []}
            if "runs/80/jobs" in path:
                return {"jobs": [writer, deployment]}
            if path.endswith("/actions/runs/90"):
                return queued
            if path.endswith("/actions/runs/80"):
                return older
            raise AssertionError(path)

        result = monitor.run_evidence("hot_cves.yml", "ScheduledRun",
                                      "Pages deployment superseded", api, now=NOW)
        self.assertEqual(result["outstanding"][1]["job"], deployment)
        self.assertIn("deployment in_progress, running", monitor.format_run(result["outstanding"][1], NOW))

    def test_same_attempt_terminal_transition_reloads_job_status(self):
        run = {"id": 80, "run_attempt": 1, "status": "in_progress"}
        reads = []

        def api(path):
            if "runs/80/jobs" in path:
                reads.append(path)
                return {"jobs": [{"id": 82, "name": "deploy / deploy", "run_attempt": 1,
                                  "status": "in_progress" if len(reads) == 1 else "completed",
                                  "conclusion": None if len(reads) == 1 else "failure"}]}
            if path.endswith("/actions/runs/80"):
                return {**run, "status": "completed"}
            raise AssertionError(path)

        rows = monitor.reconcile_active_run(run, api)
        self.assertEqual(len(reads), 2)
        self.assertEqual(rows[0]["conclusion"], "failure")
        self.assertEqual(run["status"], "completed")

        run["status"] = "in_progress"
        reads.clear()

        def stale(path):
            if "runs/80/jobs" in path:
                return {"jobs": [{"id": 82, "name": "deploy / deploy", "run_attempt": 1,
                                  "status": "in_progress"}]}
            if path.endswith("/actions/runs/80"):
                return {**run, "status": "completed"}
            raise AssertionError(path)

        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            monitor.reconcile_active_run(run, stale)

    def test_completion_reloads_jobs_even_when_previous_listing_was_terminal(self):
        run = {"id": 80, "run_attempt": 1, "status": "in_progress"}
        reads = []

        def api(path):
            if "runs/80/jobs" in path:
                reads.append(path)
                rows = [{"id": 81, "name": "ScheduledRun", "run_attempt": 1,
                         "status": "completed", "conclusion": "success"}]
                if len(reads) > 1:
                    rows.append({"id": 82, "name": "deploy / deploy", "run_attempt": 1,
                                 "status": "completed", "conclusion": "failure"})
                return {"jobs": rows}
            if path.endswith("/actions/runs/80"):
                return {**run, "status": "completed"}
            raise AssertionError(path)

        rows = monitor.reconcile_active_run(run, api)
        self.assertEqual(len(reads), 2)
        self.assertEqual(rows[-1]["conclusion"], "failure")

    def test_completed_listing_reconciles_newer_deployment_attempt(self):
        listed = {"id": 80, "run_attempt": 1, "status": "completed",
                  "updated_at": "2026-12-20T11:00:00Z"}
        retry = {**listed, "run_attempt": 2, "status": "in_progress",
                 "updated_at": "2026-12-20T11:59:00Z"}
        writer = {"id": 81, "name": "ScheduledRun", "run_attempt": 1,
                  "status": "completed", "conclusion": "success"}
        deployment = {"id": 82, "name": "deploy / deploy", "run_attempt": 2,
                      "status": "in_progress", "started_at": "2026-12-20T11:45:00Z"}
        reads = []

        def api(path):
            if "hot_cves.yml/runs" in path:
                return {"workflow_runs": [listed] if "created=2026-12-20" in path else []}
            if "runs/80/jobs" in path:
                reads.append(path)
                return {"jobs": [writer, deployment]}
            if path.endswith("/actions/runs/80"):
                return retry
            raise AssertionError(path)

        result = monitor.run_evidence("hot_cves.yml", "ScheduledRun",
                                      "Pages deployment superseded", api, now=NOW)
        self.assertEqual(len(reads), 2)
        self.assertEqual(result["latest"]["run_attempt"], 2)
        self.assertEqual(result["writer"], writer)
        self.assertEqual(result["deployment"], deployment)
        self.assertEqual(result["outstanding"][0]["job"], deployment)

        inconsistent = {"id": 80, "run_attempt": 1, "status": "completed"}

        def stale(path):
            if "runs/80/jobs" in path:
                return {"jobs": [writer, deployment]}
            if path.endswith("/actions/runs/80"):
                return inconsistent
            raise AssertionError(path)

        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            monitor.reconcile_active_run(inconsistent, stale)

    def test_reconciliation_never_accepts_an_older_attempt_after_newer_jobs(self):
        run = {"id": 80, "run_attempt": 2, "status": "completed", "conclusion": "failure"}
        rows = [{"id": 82, "name": "deploy / deploy", "run_attempt": 2,
                 "status": "completed", "conclusion": "failure"}]

        def api(path):
            if "runs/80/jobs" in path:
                return {"jobs": rows}
            if path.endswith("/actions/runs/80"):
                return {**run, "run_attempt": 1, "conclusion": "success"}
            raise AssertionError(path)

        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            monitor.reconcile_active_run(run, api)

    def test_completed_failed_run_requires_its_failed_job_evidence(self):
        run = {"id": 80, "run_attempt": 1, "status": "completed", "conclusion": "failure"}
        writer = {"id": 81, "name": "ScheduledRun", "run_attempt": 1,
                  "status": "completed", "conclusion": "success"}

        def api(path):
            if "runs/80/jobs" in path:
                return {"jobs": [writer]}
            if path.endswith("/actions/runs/80"):
                return run
            raise AssertionError(path)

        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            monitor.reconcile_active_run(run, api)

    def test_completed_deployment_retry_requires_finished_reused_writer(self):
        run = {"id": 80, "run_attempt": 2, "status": "completed", "conclusion": "success"}
        writer = {"id": 81, "name": "ScheduledRun", "run_attempt": 1, "status": "in_progress"}
        deployment = {"id": 82, "name": "deploy / deploy", "run_attempt": 2,
                      "status": "completed", "conclusion": "success"}

        def api(path):
            if "runs/80/jobs" in path:
                return {"jobs": [writer, deployment]}
            if path.endswith("/actions/runs/80"):
                return run
            raise AssertionError(path)

        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            monitor.reconcile_active_run(run, api)

    def test_completed_run_does_not_regress_to_an_old_active_status(self):
        run = {"id": 80, "run_attempt": 2, "status": "completed", "conclusion": "failure"}
        failed = {"id": 82, "name": "deploy / deploy", "run_attempt": 2,
                  "status": "completed", "conclusion": "failure"}

        def api(path):
            if "runs/80/jobs" in path:
                return {"jobs": [failed]}
            if path.endswith("/actions/runs/80"):
                return {**run, "status": "in_progress", "conclusion": None}
            raise AssertionError(path)

        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            monitor.reconcile_active_run(run, api)

    def test_successful_run_cannot_hide_a_failed_current_job(self):
        run = {"id": 80, "run_attempt": 1, "status": "completed", "conclusion": "success"}
        failed = {"id": 82, "name": "deploy / deploy", "run_attempt": 1,
                  "status": "completed", "conclusion": "failure"}

        def api(path):
            if "runs/80/jobs" in path:
                return {"jobs": [failed]}
            if path.endswith("/actions/runs/80"):
                return run
            raise AssertionError(path)

        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            monitor.reconcile_active_run(run, api)

    def test_completed_run_is_reconciled_behind_a_newer_active_writer(self):
        active = {"id": 90, "run_attempt": 1, "status": "in_progress",
                  "updated_at": "2026-12-20T12:00:00Z"}
        completed = {"id": 80, "run_attempt": 1, "status": "completed",
                     "updated_at": "2026-12-20T11:00:00Z"}
        retried = {**completed, "run_attempt": 2, "status": "in_progress",
                   "updated_at": "2026-12-20T11:59:00Z"}
        writer = {"id": 81, "name": "ScheduledRun", "run_attempt": 1,
                  "status": "completed", "conclusion": "success"}
        deployment = {"id": 82, "name": "deploy / deploy", "run_attempt": 2,
                      "status": "in_progress", "started_at": "2026-12-20T11:45:00Z"}

        def api(path):
            if "hot_cves.yml/runs" in path:
                return {"workflow_runs": [active, completed] if "created=2026-12-20" in path else
                        [active] if "status=in_progress" in path else []}
            if "runs/90/jobs" in path:
                return {"jobs": [{"id": 91, "name": "ScheduledRun", "run_attempt": 1,
                                  "status": "in_progress"}]}
            if "runs/80/jobs" in path:
                return {"jobs": [writer, deployment]}
            if path.endswith("/actions/runs/90"):
                return active
            if path.endswith("/actions/runs/80"):
                return retried
            raise AssertionError(path)

        result = monitor.run_evidence("hot_cves.yml", "ScheduledRun",
                                      "Pages deployment superseded", api, now=NOW)
        self.assertEqual(result["latest"]["id"], 90)
        self.assertEqual([row["latest"]["id"] for row in result["outstanding"]], [90, 80])
        self.assertEqual(result["outstanding"][1]["job"], deployment)

    def test_completed_run_cannot_accept_an_in_progress_writer(self):
        run = {"id": 80, "run_attempt": 1, "status": "completed"}

        def api(path):
            if "runs/80/jobs" in path:
                return {"jobs": [{"id": 81, "name": "ScheduledRun", "run_attempt": 1,
                                  "status": "in_progress"}]}
            if path.endswith("/actions/runs/80"):
                return run
            raise AssertionError(path)

        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            monitor.reconcile_active_run(run, api)

    def test_running_site_build_is_reported_before_its_deploy_starts(self):
        running = {"id": 2, "run_attempt": 1, "status": "in_progress",
                   "updated_at": "2026-12-20T11:00:00Z"}
        build_status = ["in_progress"]
        def api(path, method="GET", fields=None):
            if "site.yml/runs" in path:
                return {"workflow_runs": [running]}
            if "runs/2/jobs" in path:
                return {"jobs": [{"id": 3, "name": "build", "run_attempt": 1,
                                  "status": build_status[0], "conclusion": "success" if build_status[0] == "completed" else None,
                                  "started_at": "2026-12-20T10:00:00Z"}]}
            if path.endswith("/actions/runs/2"):
                return running
            raise AssertionError(path)
        result = monitor.run_evidence("site.yml", "deploy", "Stale Pages build", api)
        self.assertIn("running", monitor.format_run(result["outstanding"][0], NOW))
        build_status[0] = "completed"
        result = monitor.run_evidence("site.yml", "deploy", "Stale Pages build", api)
        self.assertIsNone(result["outstanding"][0]["job"])
        self.assertIn("no active job", monitor.format_run(result["outstanding"][0], NOW))

    def test_pinned_raw_state_accepts_large_valid_files(self):
        sha = "a" * 40
        def api(path):
            self.assertIn("/git/ref/heads/main", path)
            return {"object": {"sha": sha}}
        raw = '{"refreshed":"2026-12-20T11:00:00Z","queue":"' + 'x' * 1100000 + '"}'
        with mock.patch.object(monitor.subprocess, "run", return_value=mock.Mock(returncode=0,
                                                                                 stdout=raw)) as request:
            self.assertEqual(monitor.committed_refresh(api, monitor.gh_raw, NOW)[1],
                             datetime(2026, 12, 20, 11, tzinfo=timezone.utc))
            args = request.call_args.args[0]
            self.assertEqual(args, ["gh", "api", "-H", "Accept: application/vnd.github.raw+json",
                                    f"repos/{monitor.REPO}/contents/index/github_discovery_state.json?ref={sha}"])

    def test_evidence_budget_expires_before_jobs_or_incident_writes(self):
        with self.assertRaisesRegex(TimeoutError, "budget exhausted"):
            monitor.run_evidence("site.yml", "deploy", "Stale Pages build", deadline=0)
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "", "GITHUB_REPOSITORY": monitor.REPO},
                             clear=True), mock.patch.object(monitor, "sync_incident") as writes:
            self.assertEqual(monitor.main(), 2)
            writes.assert_not_called()
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "someone/fork",
                                             "GITHUB_WORKFLOW_REF": "someone/fork/.github/workflows/monitor_freshness.yml@refs/heads/main"},
                             clear=True):
            spec = importlib.util.spec_from_file_location("fork_monitor", ROOT / "scripts/monitor_freshness.py")
            fork_monitor = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fork_monitor)
            with mock.patch.object(fork_monitor, "sync_incident") as writes:
                self.assertEqual(fork_monitor.main(), 2)
                writes.assert_not_called()
        self.assertEqual(fork_monitor.REPO, monitor.REPO)
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": monitor.REPO,
                                             "GITHUB_WORKFLOW_REF": f"{monitor.REPO}/.github/workflows/site.yml@refs/heads/main"},
                             clear=True), mock.patch.object(monitor, "sync_incident") as writes:
            self.assertEqual(monitor.main(), 2)
            writes.assert_not_called()

    def test_monitor_labels_stale_and_unknown_without_live_notifications(self):
        now = datetime.now(timezone.utc)
        generated = (now - timedelta(minutes=10)).isoformat()
        stale = (now - timedelta(hours=4)).isoformat()
        hourly = {"latest": None, "job": None, "outstanding": [], "last_success": None}
        site = {**hourly, "window_days": 30}
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": monitor.REPO,
               "GITHUB_WORKFLOW_REF": f"{monitor.REPO}/.github/workflows/monitor_freshness.yml@refs/heads/main"}
        for marker, expected in ((stale, "stale:"), (None, "unknown:")):
            with self.subTest(expected=expected), mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(monitor, "public_feed", return_value=feed(marker, generated)), \
                 mock.patch.object(monitor, "committed_refresh", return_value=("a" * 40, None)), \
                 mock.patch.object(monitor, "run_evidence", side_effect=[hourly, site]), \
                 mock.patch.object(monitor, "sync_incident", return_value="Incident remains open") as incident:
                self.assertEqual(monitor.main(), 1)
                self.assertIn(f"Full refresh state: {expected}", incident.call_args.args[2])
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(monitor, "public_feed", return_value=feed(stale, generated)), \
             mock.patch.object(monitor, "committed_refresh", return_value=("a" * 40, None)), \
             mock.patch.object(monitor, "run_evidence", side_effect=TimeoutError("API timed out")), \
             mock.patch.object(monitor, "sync_incident", return_value="Incident remains open") as incident:
            self.assertEqual(monitor.main(), 1)
            detail = incident.call_args.args[2]
            self.assertIn("Outstanding hourly attempts: unknown", detail)
            self.assertIn("Outstanding site attempts: unknown", detail)
            self.assertIn("Last successful deployment: unknown (site history unavailable)", detail)
        for failing_source, expected in (("public_feed", "public feed is unavailable"),
                                         ("committed_refresh", "main marker is unavailable")):
            with self.subTest(failing_source=failing_source), \
                 mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(monitor, "public_feed", return_value=feed(stale, generated)), \
                 mock.patch.object(monitor, "committed_refresh", return_value=("a" * 40, NOW)), \
                 mock.patch.object(monitor, failing_source, side_effect=OSError("HTTP 503")), \
                 mock.patch.object(monitor, "run_evidence", side_effect=[hourly, site]), \
                 mock.patch.object(monitor, "sync_incident", return_value="Incident remains open") as incident:
                self.assertEqual(monitor.main(), 1)
                self.assertIn(f"Full refresh state: unknown: {expected}", incident.call_args.args[2])
        recent = (now - timedelta(minutes=20)).isoformat()
        for marker, committed, expected in (
            (None, now - timedelta(minutes=20), "deployed full-refresh marker is missing or invalid"),
            (recent, None, "main marker is missing or invalid"),
            (recent, now - timedelta(minutes=30), "committed full-refresh marker is older than deployed data"),
        ):
            with self.subTest(expected=expected), mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(monitor, "public_feed", return_value=feed(marker, generated)), \
                 mock.patch.object(monitor, "committed_refresh", return_value=("a" * 40, committed)), \
                 mock.patch.object(monitor, "run_evidence", side_effect=[hourly, site]), \
                 mock.patch.object(monitor, "sync_incident", return_value="Incident remains open") as incident:
                self.assertEqual(monitor.main(), 1)
                self.assertIn(f"Full refresh state: unknown: {expected}", incident.call_args.args[2])

    def test_deployment_finishing_during_inspection_uses_final_evaluation_time(self):
        hourly = {"latest": {"id": 1, "status": "completed"}, "job": {"id": 2},
                  "outstanding": [], "last_success": None}
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": monitor.REPO,
               "GITHUB_WORKFLOW_REF": f"{monitor.REPO}/.github/workflows/monitor_freshness.yml@refs/heads/main"}
        cases = (
            (datetime(2026, 12, 20, 12, tzinfo=timezone.utc),
             datetime(2026, 12, 20, 12, 3, tzinfo=timezone.utc),
             "2026-12-20T12:02:00Z", "2026-12-20T12:01:00Z", "2026-12-20T12:01:30Z"),
            (datetime(2026, 12, 20, 12, 0, 0, 250000, tzinfo=timezone.utc),
             datetime(2026, 12, 20, 12, 1, tzinfo=timezone.utc),
             "2026-12-20T12:00:00Z", "2026-12-20T12:00:00Z", "2026-12-20T12:00:00Z"),
        )
        for before, after, completed, refreshed, generated in cases:
            with self.subTest(completed=completed):
                current = [before]
                class MovingDateTime(datetime):
                    @classmethod
                    def now(cls, tz=None):
                        return current[0]
                site = {"latest": {"id": 3, "status": "completed", "conclusion": "success"},
                        "job": {"id": 4}, "outstanding": [],
                        "last_success": {"completed_at": completed}, "window_days": 33}
                def evidence(file, *args, **kwargs):
                    if file == "site.yml":
                        current[0] = after
                        return site
                    return hourly
                expected = datetime.fromisoformat(refreshed.replace("Z", "+00:00"))
                with mock.patch.dict(os.environ, env, clear=True), \
                     mock.patch.object(monitor, "datetime", MovingDateTime), \
                     mock.patch.object(monitor, "public_feed", side_effect=[
                         feed("2026-12-20T09:00:10Z", "2026-12-20T09:00:30Z"),
                         feed(refreshed, generated)]) as public, \
                     mock.patch.object(monitor, "committed_refresh", side_effect=[
                         ("a" * 40, before - timedelta(hours=3)), ("b" * 40, expected)]) as marker, \
                     mock.patch.object(monitor, "run_evidence", side_effect=evidence), \
                     mock.patch.object(monitor, "sync_incident", return_value="No incident open") as incident:
                    self.assertEqual(monitor.main(), 0)
                    self.assertTrue(incident.call_args.args[1])
                    self.assertEqual(public.call_count, 2)
                    self.assertEqual(marker.call_count, 2)
                    self.assertEqual(incident.call_args.args[0], expected)

    def test_issue_lookup_paginates_and_ignores_human_or_pull_request(self):
        api = IssueAPI(later_page=True)
        api.issues = [
            {"number": 1, "body": monitor.MARKER, "state": "open", "user": {"id": 123}},
            {"number": 2, "body": monitor.MARKER, "state": "open", "user": {"id": monitor.BOT_ID},
             "pull_request": {}},
            {"number": 50, "body": monitor.MARKER + "\nDeployed full refresh at open: unknown",
             "state": "open", "user": {"id": monitor.BOT_ID}},
        ]
        self.assertEqual([row["number"] for row in monitor.owned_issues(api)], [50])
        self.assertEqual(monitor.sync_incident(None, False, "stale", api), "Existing incident #50 remains open")
        self.assertEqual(api.posts, 0)

    def test_one_alert_one_recovery_and_uncertain_create(self):
        old = NOW - timedelta(hours=4)
        new = NOW - timedelta(minutes=10)
        api = IssueAPI(uncertain=True)
        self.assertIn("after uncertain creation", monitor.sync_incident(old, False, "stale", api))
        self.assertEqual(api.posts, 1)
        self.assertIn("remains open", monitor.sync_incident(old, False, "still stale", api))
        self.assertIn("awaits a newer", monitor.sync_incident(old, True, "partial recovery", api))
        self.assertIn("Closed incident", monitor.sync_incident(new, True, "recovered", api))
        self.assertEqual(api.posts, 1)
        self.assertEqual(api.patches, 1)
        self.assertEqual(monitor.sync_incident(new, True, "healthy", api), "No incident open")
        unknown = IssueAPI()
        monitor.sync_incident(None, False, "unknown", unknown)
        self.assertIn("Closed incident", monitor.sync_incident(new, True, "recovered", unknown))

    def test_incomplete_issue_page_never_creates_duplicate(self):
        def api(path, method="GET", fields=None):
            if path.rsplit("page=", 1)[1] == "1":
                return [{"number": number, "body": ""} for number in range(100)]
            raise TimeoutError("page two failed")
        with self.assertRaisesRegex(TimeoutError, "page two"):
            monitor.sync_incident(None, False, "unknown", api)

    def test_short_run_page_with_more_records_is_unknown(self):
        with self.assertRaisesRegex(ValueError, "Incomplete GitHub listing"):
            monitor.pages("repos/x/actions/workflows/site.yml/runs", "workflow_runs",
                          lambda path: {"total_count": 2, "workflow_runs": [{"id": 1}]})
        attempts = 0
        def recovers(path):
            nonlocal attempts
            attempts += 1
            return {"total_count": 2, "workflow_runs": [{"id": 1}] if attempts == 1 else
                    [{"id": 1}, {"id": 2}]}
        self.assertEqual(len(monitor.pages("repos/x/actions/workflows/site.yml/runs",
                                           "workflow_runs", recovers)), 2)
        self.assertEqual(attempts, 2)

    def test_creation_days_and_status_queries_recover_older_pending_runs(self):
        latest = {"id": 2, "status": "completed", "updated_at": "2026-12-20T11:00:00Z"}
        older_pending = {"id": 1, "status": "in_progress", "updated_at": "2026-12-01T10:00:00Z"}
        seen = []
        def api(path):
            seen.append(path)
            if "created=2026-12-20" in path:
                return {"total_count": 1, "workflow_runs": [latest]}
            if "status=in_progress" in path:
                return {"total_count": 1, "workflow_runs": [older_pending]}
            return {"total_count": 0, "workflow_runs": []}
        runs, days = monitor.workflow_runs("hot_cves.yml", api, NOW)
        self.assertEqual(days, 33)
        self.assertEqual({row["id"] for row in runs}, {1, 2})
        self.assertTrue(any("created=2026-12-20" in path for path in seen))
        self.assertTrue(any("status=in_progress" in path for path in seen))

    def test_completed_rerun_at_thirty_day_creation_boundary_is_visible(self):
        rerun = {"id": 1, "status": "completed", "run_attempt": 2,
                 "updated_at": "2026-12-20T00:10:00Z"}
        recent = {"id": 2, "status": "completed", "run_attempt": 1,
                  "updated_at": "2026-12-19T23:00:00Z"}
        def api(path):
            if "created=2026-11-19" in path:
                return {"total_count": 1, "workflow_runs": [rerun]}
            if "created=2026-12-19" in path:
                return {"total_count": 1, "workflow_runs": [recent]}
            if "runs/1/jobs" in path:
                return {"jobs": [{"id": 3, "name": "ScheduledRun", "run_attempt": 2,
                                  "status": "completed", "conclusion": "success"}]}
            if path.endswith("/actions/runs/1"):
                return rerun
            return {"total_count": 0, "workflow_runs": []}
        runs, days = monitor.workflow_runs("hot_cves.yml", api, NOW)
        self.assertEqual(days, 33)
        self.assertEqual({row["id"] for row in runs}, {1, 2})
        self.assertEqual(monitor.run_evidence("hot_cves.yml", "ScheduledRun",
                                              "Pages deployment superseded", api, now=NOW)["latest"]["id"], 1)

    def test_terminal_worker_is_rechecked_before_reporting_it_outstanding(self):
        latest = {"id": 2, "run_attempt": 1, "status": "completed",
                  "updated_at": "2026-12-20T12:00:00Z"}
        active = {"id": 1, "run_attempt": 1, "status": "in_progress",
                  "updated_at": "2026-12-20T11:00:00Z"}
        completed = {**active, "status": "completed", "conclusion": "success",
                     "updated_at": "2026-12-20T11:05:00Z"}
        seen = []
        def api(path):
            seen.append(path)
            if "hot_cves.yml/runs" in path:
                return {"workflow_runs": [latest, active] if "created=2026-12-20" in path else
                        [active] if "status=in_progress" in path else []}
            if "runs/1/jobs" in path:
                return {"jobs": [{"id": 2, "name": "ScheduledRun", "run_attempt": 1,
                                  "status": "completed", "conclusion": "success"}]}
            if "runs/2/jobs" in path:
                return {"jobs": [{"id": 3, "name": "ScheduledRun", "run_attempt": 1,
                                  "status": "completed", "conclusion": "success"}]}
            if path.endswith("/actions/runs/1"):
                return completed
            if path.endswith("/actions/runs/2"):
                return latest
            raise AssertionError(path)
        result = monitor.run_evidence("hot_cves.yml", "ScheduledRun",
                                      "Pages deployment superseded", api, now=NOW)
        self.assertEqual(result["latest"], latest)
        self.assertEqual(result["outstanding"], [])
        self.assertTrue(any(path.endswith("/actions/runs/1") for path in seen))

    def test_active_rerun_reloads_jobs_and_can_become_latest(self):
        queued = {"id": 2, "run_attempt": 1, "status": "queued", "updated_at": "2026-12-20T11:59:00Z"}
        worker = {"id": 1, "run_attempt": 1, "status": "in_progress", "updated_at": "2026-12-20T11:00:00Z"}
        restarted = {**worker, "run_attempt": 2, "updated_at": "2026-12-20T12:00:00Z"}
        reads = []
        def api(path):
            if "hot_cves.yml/runs" in path:
                return {"workflow_runs": [queued, worker] if "created=2026-12-20" in path else
                        [queued] if "status=queued" in path else
                        [worker] if "status=in_progress" in path else []}
            if "runs/2/jobs" in path:
                return {"jobs": []}
            if path.endswith("/actions/runs/2"):
                return queued
            if "runs/1/jobs" in path:
                reads.append(path)
                return {"jobs": [{"id": len(reads), "name": "ScheduledRun", "run_attempt": len(reads),
                                  "status": "completed" if len(reads) == 1 else "in_progress",
                                  "conclusion": "failure" if len(reads) == 1 else None}]}
            if path.endswith("/actions/runs/1"):
                return restarted
            raise AssertionError(path)
        result = monitor.run_evidence("hot_cves.yml", "ScheduledRun",
                                      "Pages deployment superseded", api, now=NOW)
        self.assertEqual(len(reads), 2)
        self.assertEqual(result["latest"]["id"], 1)
        self.assertEqual(result["latest"]["run_attempt"], 2)
        self.assertEqual(result["job"]["run_attempt"], 2)
        self.assertEqual(len(result["outstanding"]), 2)

    def test_older_active_site_attempt_is_inspected_beyond_success_cutoff(self):
        recent = {"id": 2, "run_attempt": 1, "status": "completed", "updated_at": "2026-12-20T11:00:00Z"}
        older = {"id": 1, "run_attempt": 1, "status": "in_progress", "updated_at": "2026-12-20T10:00:00Z"}
        finished = {**older, "status": "completed", "conclusion": "success"}
        def api(path):
            if "site.yml/runs" in path:
                return {"workflow_runs": [recent, older] if "created=2026-12-20" in path else
                        [older] if "status=in_progress" in path else []}
            if "runs/1/jobs" in path:
                return {"jobs": [{"id": 10, "name": "deploy", "run_attempt": 1, "status": "completed",
                                  "conclusion": "success", "completed_at": "2026-12-20T12:00:00Z",
                                  "steps": [{"name": "Deploy to GitHub Pages", "conclusion": "success"}]}]}
            if "runs/2/jobs" in path:
                return {"jobs": [{"id": 20, "name": "deploy", "run_attempt": 1, "status": "completed",
                                  "conclusion": "success", "completed_at": "2026-12-20T11:00:00Z",
                                  "steps": [{"name": "Deploy to GitHub Pages", "conclusion": "success"}]}]}
            if path.endswith("/actions/runs/1"):
                return finished
            if path.endswith("/actions/runs/2"):
                return recent
            raise AssertionError(path)
        result = monitor.run_evidence("site.yml", "deploy", "Stale Pages build", api, now=NOW)
        self.assertEqual(result["last_success"]["run_id"], 1)
        self.assertEqual(result["last_success"]["completed_at"], "2026-12-20T12:00:00Z")
        self.assertEqual(result["outstanding"], [])

    def test_a_completed_run_is_refreshed_after_disappearing_from_active_filter(self):
        active = {"id": 1, "status": "in_progress"}
        completed = {"id": 1, "status": "completed"}
        def api(path):
            if "created=2026-12-20" in path:
                return {"total_count": 1, "workflow_runs": [active]}
            if path.endswith("/actions/runs/1"):
                return completed
            return {"total_count": 0, "workflow_runs": []}
        runs, _ = monitor.workflow_runs("hot_cves.yml", api, NOW)
        self.assertEqual(runs, [completed])

    def test_deadline_is_checked_between_paginated_requests(self):
        clock = [0.0]
        calls = []
        def api(path):
            calls.append(path)
            clock[0] = 2.0
            return {"total_count": 101, "workflow_runs": [{"id": id} for id in range(100)]}
        with mock.patch.object(monitor.time, "monotonic", side_effect=lambda: clock[0]):
            with self.assertRaisesRegex(TimeoutError, "budget exhausted"):
                monitor.run_evidence("hot_cves.yml", "ScheduledRun", "Pages deployment superseded",
                                     api, deadline=1.0)
        self.assertEqual(len(calls), 1)
        clock[0] = 9.5
        with mock.patch.object(monitor.time, "monotonic", side_effect=lambda: clock[0]), \
             mock.patch.object(monitor.subprocess, "run", return_value=mock.Mock(returncode=0,
                                                                                 stdout="{}")) as request:
            monitor.bounded_evidence_api(monitor.gh_api, 10.0)("repos/x/actions/runs/1")
            self.assertLessEqual(request.call_args.kwargs["timeout"], 0.5)

    def test_pacemaker_keeps_one_waiting_hourly_run_and_dispatches_monitor(self):
        workflow = (ROOT / ".github/workflows/pacemaker.yml").read_text()
        script = textwrap.dedent(workflow.split("        run: |\n", 1)[1])
        cases = [
            ('normal', '', '', '', '', False, 1, 0),
            ('in_progress_only', '', 'in_progress', '', '', False, 1, 0),
            ('old_pending_rerun', '', 'pending', '', '', False, 0, 0),
            ('queued_transition', '', '', '', '', False, 0, 0),
            ('requested', '', 'requested', '', '', False, 0, 0),
            ('waiting', '', 'waiting', '', '', False, 0, 0),
            ('decisive_waiter', '', 'requested', 'queued', '', False, 0, 0),
            ('lookup_error', '', '', 'requested', '', False, 1, 0),
            ('lookup_error_waiter', '', 'pending', 'requested', '', False, 0, 0),
            ('stalled_lookup_waiter', '', 'pending', '', '', False, 0, 0),
            ('malformed', '', '', '', 'requested', False, 1, 0),
            ('lookup_timeout', '', '', '', '', True, 1, 0),
            ('hourly_failure', 'hot_cves.yml', '', '', '', False, 1, 1),
            ('monitor_failure', 'monitor_freshness.yml', 'pending', '', '', False, 0, 1),
            ('successor_failure', 'pacemaker.yml', 'pending', '', '', False, 0, 1),
            ('successor_failure_no_waiter', 'pacemaker.yml', '', '', '', False, 1, 1),
            ('both_failures', 'hot_cves.yml,monitor_freshness.yml', '', '', '', False, 1, 1),
        ]
        for label, failed, waiter, lookup_error, malformed, timed_out, hourly_calls, exit_code in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                gh = root / "gh"
                gh.write_text("#!/usr/bin/env python3\nimport os,sys\n"
                              "from pathlib import Path\n"
                              "args=sys.argv[1:]\n"
                              "Path(os.environ['CALLS']).open('a').write(' '.join(args)+'\\n')\n"
                              "if args[:2] == ['run','list']:\n"
                              " workflow=args[args.index('--workflow')+1]\n"
                              " if workflow=='pacemaker.yml': print('0'); sys.exit(0)\n"
                              " if workflow!='hot_cves.yml' or args[args.index('--branch')+1]!='main' or args[args.index('--limit')+1]!='1' or '--created' in args or '--json' not in args or args[args.index('--json')+1]!='databaseId' or '--jq' not in args or args[args.index('--jq')+1]!='length': sys.exit(4)\n"
                              " status=args[args.index('--status')+1]\n"
                              " if os.environ['TRANSITION']=='1' and status=='queued':\n"
                              "  probes=sum('--status queued' in line for line in Path(os.environ['CALLS']).read_text().splitlines())\n"
                              "  print('1' if probes==2 else '0'); sys.exit(0)\n"
                              " if status==os.environ['LOOKUP_ERROR']: sys.exit(2)\n"
                              " if status==os.environ['MALFORMED']: print('n/a'); sys.exit(0)\n"
                              " print('1' if status==os.environ['WAITER'] else '0'); sys.exit(0)\n"
                              "sys.exit(int(args[:2]==['workflow','run'] and args[2] in os.environ['FAIL_ON'].split(',')))\n")
                gh.chmod(0o755)
                sleep = root / "sleep"
                sleep.write_text("#!/bin/sh\nexit 0\n")
                sleep.chmod(0o755)
                timeout = root / 'timeout'
                timeout.write_text("#!/bin/sh\n"
                                   "echo \"$*\" >> \"$TIMEOUT_CALLS\"\n"
                                   "if [ \"$TIMEOUT_FAIL\" = 1 ] && [ \"$1\" = 20s ]; then exit 124; fi\n"
                                   "if [ \"$STALL_REQUESTED\" = 1 ] && [ \"$1\" = 3s ]; then\n"
                                   " case \" $* \" in *' --status requested '*) exit 124;; esac\n"
                                   "fi\n"
                                   "shift\nexec \"$@\"\n")
                timeout.chmod(0o755)
                calls = root / "calls"
                env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "CALLS": str(calls),
                       "FAIL_ON": failed, "WAITER": waiter, "LOOKUP_ERROR": lookup_error,
                       "MALFORMED": malformed, "TIMEOUT_FAIL": str(int(timed_out)),
                       "STALL_REQUESTED": str(int(label == 'stalled_lookup_waiter')),
                       "TIMEOUT_CALLS": str(root / 'timeout-calls'),
                       "TRANSITION": str(int(label == 'queued_transition')),
                       "GITHUB_RUN_ID": "100", "GITHUB_REPOSITORY": "0xMarcio/pocindex"}
                done = subprocess.run(["bash", "-e", "-c", script], env=env, text=True,
                                      capture_output=True, timeout=10)
                self.assertEqual(done.returncode, exit_code, done.stderr)
                seen = calls.read_text()
                self.assertEqual(seen.count("workflow run pacemaker.yml"),
                                 3 if 'pacemaker.yml' in failed.split(',') else 1)
                self.assertEqual(seen.count("workflow run hot_cves.yml"), hourly_calls)
                self.assertEqual(seen.count("workflow run monitor_freshness.yml"), 1)
                self.assertNotIn('--created', seen)
                if label == 'queued_transition':
                    statuses = [line.split('--status ')[1].split()[0] for line in seen.splitlines()
                                if '--workflow hot_cves.yml' in line]
                    self.assertEqual(statuses, ['requested', 'waiting', 'queued', 'pending', 'queued'])
                if label in {'lookup_error', 'malformed', 'lookup_timeout'}:
                    self.assertIn('Could not inspect queued hourly runs', done.stdout)
                if label == 'lookup_error_waiter':
                    self.assertNotIn('Could not inspect queued hourly runs', done.stdout)
                if label == 'stalled_lookup_waiter':
                    self.assertIn('3s gh run list', (root / 'timeout-calls').read_text())
                    self.assertIn('--status pending', seen)
                    self.assertNotIn('Could not inspect queued hourly runs', done.stdout)


if __name__ == "__main__":
    unittest.main()
