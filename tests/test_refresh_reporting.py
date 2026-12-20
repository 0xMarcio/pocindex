"""Exercise the hourly marker and final status without running data collection."""

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import record_full_refresh
import report_refresh_status
import update_cves

WORKFLOW = (ROOT / ".github/workflows/hot_cves.yml").read_text()
STEPS = ("checkout", "python", "pending", "discovery", "readme_discovery",
         "repository_metadata", "trending", "ingest", "refresh", "releases",
         "hero", "counts", "commit", "deploy_site", "archive_dispatch")


def step(identifier):
    text = WORKFLOW.split(f"        id: {identifier}\n", 1)[1]
    return text.split("\n      - name:", 1)[0]


class RefreshReportingTests(unittest.TestCase):
    def test_marker_requires_contiguous_coverage_and_writes_atomically(self):
        now = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            original = {"years": {}, "pending": {}, "readme": "2026-12-20T06:00:00+00:00",
                        "readme_current": "2026-12-20T10:00:00+00:00",
                        "readme_tree_progress": {"owner/repo": {"revision": "a" * 40, "trees": {}}},
                        "refreshed": "2026-12-19T10:00:00Z"}
            path.write_text(json.dumps(original))
            with mock.patch.object(update_cves, "DISCOVERY_STATE_FILE", path), \
                    mock.patch.object(record_full_refresh.sync_repo_metadata,
                                      "outstanding_repository_metadata", return_value=set()):
                self.assertFalse(record_full_refresh.record(now))
                self.assertEqual(json.loads(path.read_text()), original)
                path.write_text(json.dumps({**original, "readme": "2026-12-20T09:00:00+00:00"}))
                self.assertFalse(record_full_refresh.record(now))
                complete = {**original, "readme": "2026-12-20T09:00:00+00:00",
                            "readme_tree_progress": {}}
                path.write_text(json.dumps(complete))
                with mock.patch.object(Path, "replace", side_effect=OSError("write failed")):
                    with self.assertRaisesRegex(OSError, "write failed"):
                        record_full_refresh.record(now)
                self.assertEqual(json.loads(path.read_text()), complete)
                self.assertTrue(record_full_refresh.record(now))
                saved = json.loads(path.read_text())
                self.assertEqual(saved["refreshed"], "2026-12-20T10:00:00Z")
                self.assertEqual(saved["readme_tree_progress"], {})

    def test_marker_step_outputs_drive_reporter_for_complete_gap_and_write_failure(self):
        complete = {"years": {}, "pending": {}, "readme": "2026-12-20T09:00:00+00:00",
                    "readme_current": "2026-12-20T10:00:00+00:00",
                    "readme_tree_progress": {}, "refreshed": "2026-12-19T10:00:00Z"}
        for case in ("complete", "gap", "write failure"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "state.json"
                output = Path(directory) / "step-output"
                summary = Path(directory) / "summary"
                state = {**complete}
                if case == "gap":
                    state["readme_tree_progress"] = {"owner/repo": {"revision": "a" * 40, "trees": {}}}
                path.write_text(json.dumps(state))
                with mock.patch.object(update_cves, "DISCOVERY_STATE_FILE", path), \
                     mock.patch.object(record_full_refresh.sync_repo_metadata,
                                       "outstanding_repository_metadata", return_value=set()), \
                     mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
                    if case == "write failure":
                        with mock.patch.object(Path, "replace", side_effect=OSError("write failed")):
                            with self.assertRaisesRegex(OSError, "write failed"):
                                record_full_refresh.main()
                    else:
                        self.assertEqual(record_full_refresh.main(), 0)
                values = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
                outcomes = dict.fromkeys(STEPS, "success")
                outcomes["deploy_site"] = "skipped"
                if case == "write failure":
                    outcomes["refresh"] = "failure"
                env = {"STEP_OUTCOMES": " ".join(f"{key}={value}" for key, value in outcomes.items()),
                       "COVERAGE_GAP": values.get("coverage_gap", ""),
                       "COVERAGE_KIND": values.get("coverage_kind", ""),
                       "RECORDED": values.get("recorded", ""), "COMMITTED": "false", "PUSHED": "false",
                       "GITHUB_STEP_SUMMARY": str(summary)}
                with mock.patch.dict(os.environ, env):
                    self.assertEqual(report_refresh_status.main(), 0 if case == "complete" else 1)
                self.assertEqual(values.get("recorded"),
                                 "true" if case == "complete" else "false" if case == "gap" else None)
                self.assertEqual(values.get("coverage_gap"),
                                 "false" if case == "complete" else "true" if case == "gap" else None)
                self.assertIn({"complete": "Complete hourly refresh", "gap": "README coverage gap",
                               "write failure": "refresh (failure)"}[case], summary.read_text())

    def test_workflow_uses_stable_ids_and_reports_every_stage(self):
        for identifier in STEPS:
            self.assertIn(f"        id: {identifier}\n", WORKFLOW)
            self.assertIn(f"{identifier}=${{{{ steps.{identifier}.outcome }}}}", WORKFLOW)
        self.assertIn("continue-on-error: true", step("refresh"))
        self.assertIn("python3 scripts/record_full_refresh.py", step("refresh"))
        self.assertIn("committed=true", step("commit"))
        self.assertIn("pushed=true", step("commit"))
        self.assertIn("push_target=$(git rev-parse HEAD)", step("commit"))
        commit = step("commit")
        self.assertLess(commit.index("push_target=$(git rev-parse HEAD)"),
                        commit.index("if git push origin HEAD:main"))
        self.assertIn("PUSH_TARGET: ${{ steps.commit.outputs.push_target }}", WORKFLOW)
        self.assertIn("success() && !cancelled()", step("commit"))
        self.assertIn("!cancelled()", step("deploy_site"))
        self.assertIn("!cancelled()", step("archive_dispatch"))
        self.assertLess(step("commit").index("committed=true"), step("commit").index("pushed=true"))
        self.assertIn('gh workflow run archive_pocs.yml -R "$GITHUB_REPOSITORY"', step("archive_dispatch"))
        self.assertIn("if: always()", WORKFLOW.split("      - name: Report hourly refresh status", 1)[1])
        self.assertIn("scripts/report_refresh_status.py", WORKFLOW)
        self.assertIn("RECORDED: ${{ steps.refresh.outputs.recorded }}", WORKFLOW)
        self.assertIn("COVERAGE_KIND: ${{ steps.refresh.outputs.coverage_kind }}", WORKFLOW)

    def test_marker_blocks_late_published_metadata_retry(self):
        now = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            output = Path(directory) / "output"
            original = {"years": {}, "pending": {}, "readme": "2026-12-20T09:00:00+00:00",
                        "readme_current": now.isoformat(), "refreshed": "2026-12-19T10:00:00Z"}
            path.write_text(json.dumps(original))
            with mock.patch.object(update_cves, "DISCOVERY_STATE_FILE", path), \
                    mock.patch.object(record_full_refresh.sync_repo_metadata,
                                      "outstanding_repository_metadata", return_value={"owner/reappeared"}), \
                    mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
                self.assertEqual(record_full_refresh.main(), 0)
            self.assertEqual(json.loads(path.read_text()), original)
            values = dict(line.split("=", 1) for line in output.read_text().splitlines())
            self.assertEqual(values["coverage_gap"], "true")
            self.assertEqual(values["coverage_kind"], "metadata")
            self.assertEqual(values["recorded"], "false")
            outcomes = dict.fromkeys(STEPS, "success")
            outcomes.update(deploy_site="skipped", archive_dispatch="success")
            summary = Path(directory) / 'summary'
            env = {"STEP_OUTCOMES": " ".join(f"{key}={value}" for key, value in outcomes.items()),
                   "COVERAGE_GAP": values["coverage_gap"], "COVERAGE_KIND": values["coverage_kind"],
                   "RECORDED": values["recorded"], "COMMITTED": "false", "PUSHED": "false",
                   "GITHUB_STEP_SUMMARY": str(summary)}
            with mock.patch.dict(os.environ, env):
                self.assertEqual(report_refresh_status.main(), 1)
            self.assertIn("repository metadata coverage gap", summary.read_text())

    def test_marker_and_reporter_include_both_coverage_gaps(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'state.json'
            output = Path(directory) / 'output'
            summary = Path(directory) / 'summary'
            original = {"years": {}, "pending": {}, "readme": "2026-12-20T06:00:00+00:00",
                        "readme_current": "2026-12-20T10:00:00+00:00",
                        "readme_tree_progress": {"owner/repo": {"revision": "a" * 40, "trees": {}}},
                        "refreshed": "2026-12-19T10:00:00Z"}
            path.write_text(json.dumps(original))
            with mock.patch.object(update_cves, 'DISCOVERY_STATE_FILE', path), \
                    mock.patch.object(record_full_refresh.sync_repo_metadata,
                                      'outstanding_repository_metadata', return_value={'owner/repo'}), \
                    mock.patch.dict(os.environ, {'GITHUB_OUTPUT': str(output)}):
                self.assertEqual(record_full_refresh.main(), 0)
            self.assertEqual(json.loads(path.read_text()), original)
            values = dict(line.split('=', 1) for line in output.read_text().splitlines())
            self.assertEqual(values['coverage_kind'], 'readme,metadata')
            outcomes = dict.fromkeys(STEPS, 'success')
            outcomes['deploy_site'] = 'skipped'
            with mock.patch.dict(os.environ, {
                    'STEP_OUTCOMES': ' '.join(f'{key}={value}' for key, value in outcomes.items()),
                    'COVERAGE_GAP': values['coverage_gap'], 'COVERAGE_KIND': values['coverage_kind'],
                    'RECORDED': values['recorded'], 'COMMITTED': 'false', 'PUSHED': 'false',
                    'GITHUB_STEP_SUMMARY': str(summary)}):
                self.assertEqual(report_refresh_status.main(), 1)
            self.assertIn('README coverage gap', summary.read_text())
            self.assertIn('repository metadata coverage gap', summary.read_text())

    def test_complete_no_change_and_deployed_refresh(self):
        outcomes = dict.fromkeys(STEPS, "success")
        outcomes["deploy_site"] = "skipped"
        self.assertEqual(report_refresh_status.status(outcomes, False, False, False)[0], True)
        self.assertIn("No tracked changes", report_refresh_status.status(outcomes, False, False, False)[2])
        outcomes["deploy_site"] = "success"
        self.assertEqual(report_refresh_status.status(outcomes, False, True, True)[0], True)
        self.assertIn("pushed and deployed", report_refresh_status.status(outcomes, False, True, True)[2])
        self.assertFalse(report_refresh_status.status(outcomes, False, True, True, recorded=False)[0])

    def test_gap_failed_marker_push_exhaustion_and_unverified_deployment(self):
        outcomes = dict.fromkeys(STEPS, "success")
        outcomes["deploy_site"] = "success"
        clean, title, detail = report_refresh_status.status(outcomes, True, True, True)
        self.assertFalse(clean)
        self.assertIn("coverage gap", detail)
        self.assertEqual(title, "Incomplete hourly refresh")
        outcomes["refresh"] = "failure"
        outcomes["commit"] = "failure"
        outcomes["deploy_site"] = "skipped"
        clean, _, detail = report_refresh_status.status(outcomes, False, True, False)
        self.assertFalse(clean)
        self.assertIn("refresh (failure)", detail)
        self.assertIn("commit (failure)", detail)
        self.assertIn("committed locally but not pushed", detail)
        outcomes["commit"] = "success"
        outcomes["refresh"] = "success"
        clean, _, detail = report_refresh_status.status(outcomes, False, True, True)
        self.assertFalse(clean)
        self.assertIn("deployment (skipped)", detail)
        self.assertIn("deployment is unverified", detail)

    def test_uncertain_push_is_not_reported_as_definitely_local(self):
        outcomes = dict.fromkeys(STEPS, "success")
        outcomes["deploy_site"] = "skipped"
        clean, _, detail = report_refresh_status.status(outcomes, False, True, None)
        self.assertFalse(clean)
        self.assertIn("push is unverified", detail)
        self.assertNotIn("locally but not pushed", detail)
        with mock.patch.object(report_refresh_status.subprocess, "run") as run:
            run.return_value = mock.Mock(stdout="a" * 40 + "\trefs/heads/main\n")
            self.assertTrue(report_refresh_status.verified_push("a" * 40))
            self.assertIsNone(report_refresh_status.verified_push("b" * 40))
            self.assertIsNone(report_refresh_status.verified_push(""))
            self.assertEqual(run.call_count, 2)
            with tempfile.TemporaryDirectory() as directory:
                summary = Path(directory) / "summary"
                env = {"STEP_OUTCOMES": " ".join(f"{key}={value}" for key, value in outcomes.items()),
                       "COMMITTED": "true", "PUSHED": "", "PUSH_TARGET": "b" * 40,
                       "GITHUB_STEP_SUMMARY": str(summary)}
                with mock.patch.dict(os.environ, env):
                    self.assertEqual(report_refresh_status.main(), 1)
                self.assertIn("push is unverified", summary.read_text())
                self.assertNotIn("locally but not pushed", summary.read_text())

    def test_rebased_push_target_verifies_lost_acknowledgement(self):
        commit = step("commit")
        script = textwrap.dedent(commit.split("          for attempt in 1 2 3; do\n", 1)[1]
                                 .split("          exit 1", 1)[0])
        script = "for attempt in 1 2 3; do\n" + script + "exit 1\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake_git = root / "git"
            fake_git.write_text("#!/usr/bin/env python3\nimport os,sys\nfrom pathlib import Path\n"
                                "state=Path(os.environ['GIT_STATE'])\n"
                                "remote=Path(os.environ['GIT_REMOTE'])\n"
                                "pushes=Path(os.environ['GIT_PUSHES'])\nargs=sys.argv[1:]\n"
                                "if args[:2]==['rev-parse','HEAD']:\n"
                                " print(('b' if state.exists() else 'a')*40)\n"
                                "elif args[0]=='push':\n"
                                " count=int(pushes.read_text())+1 if pushes.exists() else 1\n"
                                " pushes.write_text(str(count))\n"
                                " if count>=2: remote.write_text('b'*40)\n"
                                " sys.exit(1)\n"
                                "elif args[0]=='fetch':\n pass\n"
                                "elif args[0]=='rebase':\n state.write_text('rebased')\n"
                                "elif args[0]=='ls-remote':\n print(remote.read_text()+'\\trefs/heads/main')\n"
                                "else:\n sys.exit(2)\n")
            fake_git.chmod(0o755)
            output = root / "step-output"
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}",
                   "GIT_STATE": str(root / "state"), "GIT_REMOTE": str(root / "remote"),
                   "GIT_PUSHES": str(root / "pushes"), "GITHUB_OUTPUT": str(output)}
            done = subprocess.run(["bash", "-e", "-c", script], cwd=root, env=env,
                                  text=True, capture_output=True, timeout=10)
            self.assertEqual(done.returncode, 1, done.stderr)
            values = [line.split("=", 1) for line in output.read_text().splitlines()]
            self.assertEqual([value for key, value in values if key == "push_target"],
                             ["a" * 40, "b" * 40, "b" * 40])
            self.assertNotIn(["pushed", "true"], values)
            self.assertEqual((root / "remote").read_text(), "b" * 40)
            summary = root / "summary"
            outcomes = dict.fromkeys(STEPS, "success")
            outcomes["commit"] = "failure"
            outcomes["deploy_site"] = "skipped"
            report_env = {**env, "STEP_OUTCOMES": " ".join(f"{key}={value}" for key, value in outcomes.items()),
                          "COMMITTED": "true", "PUSHED": "", "PUSH_TARGET": "b" * 40,
                          "RECORDED": "true", "GITHUB_STEP_SUMMARY": str(summary)}
            with mock.patch.dict(os.environ, report_env):
                self.assertEqual(report_refresh_status.main(), 1)
            self.assertIn("Changes were pushed; deployment is unverified", summary.read_text())
            self.assertIn("commit (failure)", summary.read_text())

    def test_skipped_unknown_checkout_and_archive_failure_stay_red(self):
        outcomes = dict.fromkeys(STEPS, "success")
        outcomes["deploy_site"] = "skipped"
        for name, value in (("readme_discovery", "skipped"), ("checkout", "failure"),
                            ("python", ""), ("archive_dispatch", "failure")):
            with self.subTest(name=name):
                changed = {**outcomes, name: value}
                clean, title, detail = report_refresh_status.status(changed, False, False, False)
                self.assertFalse(clean)
                self.assertIn(name.replace("_", " ") if name == "archive_dispatch" else name, detail)
                if name == "archive_dispatch":
                    self.assertEqual(title, "Full refresh complete; archive dispatch failed")
                else:
                    self.assertEqual(title, "Incomplete hourly refresh")
        cancelled = {**outcomes, "readme_discovery": "cancelled"}
        self.assertFalse(report_refresh_status.status(cancelled, False, False, False)[0])

    def test_empty_checkout_uses_fallback_and_keeps_original_failures(self):
        source = WORKFLOW.split("      - name: Report hourly refresh status\n", 1)[1]
        script = textwrap.dedent(source.split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary"
            env = {**os.environ, "STEP_OUTCOMES": "checkout=failure python=skipped archive_dispatch=failure",
                   "GITHUB_STEP_SUMMARY": str(summary)}
            done = subprocess.run(["bash", "-e", "-c", script], cwd=directory, env=env,
                                  text=True, capture_output=True, timeout=10)
            self.assertEqual(done.returncode, 1, done.stderr)
            self.assertIn("checkout=failure", summary.read_text())
            self.assertIn("archive_dispatch=failure", done.stdout)

    def test_deploy_watch_refuses_dispatch_when_job_budget_is_exhausted(self):
        source = (ROOT / ".github/actions/deploy-site/action.yml").read_text()
        script = textwrap.dedent(source.split("      run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            git = Path(directory) / "git"
            git.write_text("#!/bin/sh\necho aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n")
            git.chmod(0o755)
            calls = Path(directory) / "gh-calls"
            gh = Path(directory) / "gh"
            gh.write_text("#!/bin/sh\necho called >> \"$GH_CALLS\"\nexit 1\n")
            gh.chmod(0o755)
            env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}",
                   "JOB_STARTED": "1", "GITHUB_REPOSITORY": "0xMarcio/pocindex",
                   "GH_CALLS": str(calls)}
            done = subprocess.run(["bash", "-e", "-c", script], cwd=directory, env=env,
                                  text=True, capture_output=True, timeout=10)
            self.assertEqual(done.returncode, 1, done.stderr)
            self.assertIn("no time left", done.stdout)
            self.assertFalse(calls.exists())

    def test_deploy_action_still_serves_callers_without_hourly_clock(self):
        source = (ROOT / ".github/actions/deploy-site/action.yml").read_text()
        script = textwrap.dedent(source.split("      run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = root / "calls"
            git = root / "git"
            git.write_text("#!/bin/sh\n"
                           "if [ \"$1\" = rev-parse ]; then echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; "
                           "else printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\trefs/heads/main\\n'; fi\n")
            git.chmod(0o755)
            gh = root / "gh"
            gh.write_text("#!/bin/sh\necho \"$*\" >> \"$CALLS\"\n"
                          "if [ \"$1\" = api ]; then echo 42; fi\n")
            gh.chmod(0o755)
            timeout = root / "timeout"
            timeout.write_text("#!/bin/sh\necho unexpected timeout >&2\nexit 99\n")
            timeout.chmod(0o755)
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "CALLS": str(calls),
                   "GITHUB_REPOSITORY": "0xMarcio/pocindex"}
            env.pop("JOB_STARTED", None)
            done = subprocess.run(["bash", "-e", "-c", script], cwd=root, env=env,
                                  text=True, capture_output=True, timeout=10)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("actions/workflows/site.yml/dispatches", calls.read_text())
            self.assertIn("run watch 42", calls.read_text())

    def test_deploy_budget_exhaustion_after_watch_retry_is_visible(self):
        source = (ROOT / ".github/actions/deploy-site/action.yml").read_text()
        script = textwrap.dedent(source.split("      run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = root / "git"
            git.write_text("#!/bin/sh\nif [ \"$1\" = rev-parse ]; then echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; "
                           "else printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\trefs/heads/main\\n'; fi\n")
            git.chmod(0o755)
            gh = root / "gh"
            gh.write_text("#!/bin/sh\nif [ \"$1\" = api ]; then echo 42; else "
                          "echo 'failed to get run: temporary' >&2; exit 1; fi\n")
            gh.chmod(0o755)
            timeout = root / "timeout"
            timeout.write_text("#!/bin/sh\necho \"$*\" >> \"$TIMEOUT_CALLS\"\n"
                               "while [ \"${1#-}\" != \"$1\" ]; do shift; done\n"
                               "shift\nexec \"$@\"\n")
            timeout.chmod(0o755)
            sleep = root / "sleep"
            sleep.write_text("#!/bin/sh\nexit 0\n")
            sleep.chmod(0o755)
            clock = root / "date"
            clock.write_text("#!/bin/sh\ncount=$(cat \"$CLOCK_CALLS\" 2>/dev/null || echo 0)\n"
                             "count=$((count + 1))\necho \"$count\" > \"$CLOCK_CALLS\"\n"
                             "if [ \"$count\" -le 7 ]; then echo 6000; else echo 7000; fi\n")
            clock.chmod(0o755)
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "CLOCK_CALLS": str(root / "clock-calls"),
                   "TIMEOUT_CALLS": str(root / "timeout-calls"), "JOB_STARTED": "1000",
                   "GITHUB_REPOSITORY": "0xMarcio/pocindex"}
            done = subprocess.run(["bash", "-e", "-c", script], cwd=root, env=env,
                                  text=True, capture_output=True, timeout=10)
            self.assertEqual(done.returncode, 1, done.stderr)
            self.assertIn("failed to get run: temporary", done.stderr)
            self.assertIn("Hourly job has no time left", done.stderr)
            watch = [line for line in (root / "timeout-calls").read_text().splitlines()
                     if "gh run watch" in line]
            self.assertEqual(len(watch), 1)
            self.assertIn("--signal=TERM --kill-after=10 280 gh run watch 42 -R 0xMarcio/pocindex",
                          watch[0])

    def test_reporter_writes_summary_and_fails_after_second_stage_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary"
            outcomes = dict.fromkeys(STEPS, "success")
            outcomes.update(readme_discovery="failure", archive_dispatch="failure", deploy_site="success")
            env = {"STEP_OUTCOMES": " ".join(f"{key}={value}" for key, value in outcomes.items()),
                   "GITHUB_STEP_SUMMARY": str(summary), "COMMITTED": "true", "PUSHED": "true",
                   "RECORDED": "true"}
            with mock.patch.dict(os.environ, env):
                self.assertEqual(report_refresh_status.main(), 1)
            text = summary.read_text()
            self.assertIn("readme_discovery (failure)", text)
            self.assertIn("archive dispatch (failure)", text)
            self.assertIn("pushed and deployed", text)


if __name__ == "__main__":
    unittest.main()
