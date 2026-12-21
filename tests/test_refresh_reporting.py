"""Exercise the hourly marker and final status without running data collection."""

import json
import os
import re
import shutil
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
         "hero", "counts", "commit", "published", "archive_dispatch")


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
        self.assertIn("pushed=true", step("published"))
        self.assertIn("push_target=$(git rev-parse HEAD)", step("commit"))
        commit = step("commit")
        self.assertLess(commit.index("push_target=$(git rev-parse HEAD)"),
                        commit.index("if git push origin HEAD:main"))
        self.assertIn("PUSH_TARGET: ${{ steps.commit.outputs.push_target }}", WORKFLOW)
        self.assertIn("success() && !cancelled()", step("commit"))
        self.assertIn("always() && !cancelled()", step("published"))
        self.assertIn("!cancelled()", step("archive_dispatch"))
        self.assertLess(step("commit").index("committed=true"), step("commit").index("pushed=true"))
        self.assertIn('gh workflow run archive_pocs.yml -R "$GITHUB_REPOSITORY"', step("archive_dispatch"))
        self.assertIn("if: always()", WORKFLOW.split("      - name: Report hourly refresh status", 1)[1])
        self.assertIn("scripts/report_refresh_status.py", WORKFLOW)
        self.assertIn("RECORDED: ${{ steps.refresh.outputs.recorded }}", WORKFLOW)
        self.assertIn("COVERAGE_KIND: ${{ steps.refresh.outputs.coverage_kind }}", WORKFLOW)
        self.assertIn("          PUSHED: ${{ steps.published.outputs.pushed }}", WORKFLOW.splitlines())
        self.assertIn("          COMMIT_PUSHED: ${{ steps.commit.outputs.pushed }}", WORKFLOW.splitlines())
        self.assertIn("          DEPLOYMENT_DEFERRED: 'true'", WORKFLOW.splitlines())
        self.assertIn("          CANCELLED: ${{ job.status == 'cancelled' }}", WORKFLOW.splitlines())
        self.assertIn("      pushed: ${{ steps.published.outputs.pushed }}", WORKFLOW.splitlines())
        self.assertIn("      target_sha: ${{ steps.published.outputs.target_sha }}", WORKFLOW.splitlines())
        deploy = WORKFLOW.split("\n  deploy:\n", 1)[1]
        self.assertIn("    if: ${{ !cancelled() && needs.ScheduledRun.outputs.pushed == 'true' }}",
                      deploy.splitlines())
        self.assertIn("uses: ./.github/workflows/deploy_committed_site.yml", deploy)
        self.assertIn("      target_sha: ${{ needs.ScheduledRun.outputs.target_sha }}", deploy.splitlines())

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

    def test_final_push_ack_loss_is_shared_with_reporter_and_deployment(self):
        commit = step("commit")
        loop = re.search(r"(?ms)^          for attempt in 1 2 3; do\n.*?"
                         r"^          done\n          exit 1", commit)
        self.assertIsNotNone(loop)
        verify = textwrap.dedent(step("published").split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git_env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
            real_git = shutil.which("git")
            self.assertIsNotNone(real_git)
            remote = root / "remote.git"
            seed = root / "seed"
            seed.mkdir()

            def git(*args, cwd=seed):
                return subprocess.check_output([real_git, *args], cwd=cwd, env=git_env,
                                               text=True, stderr=subprocess.PIPE, timeout=20).strip()

            git("init", "-b", "main")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.com")
            (seed / "base.txt").write_text("base\n")
            git("add", "base.txt")
            git("commit", "-m", "base")
            git("init", "--bare", str(remote))
            git("remote", "add", "origin", str(remote))
            git("push", "-u", "origin", "main")
            checkout = root / "checkout"
            git("clone", "--branch", "main", str(remote), str(checkout))
            git("config", "user.name", "Test", cwd=checkout)
            git("config", "user.email", "test@example.com", cwd=checkout)
            (checkout / "writer.txt").write_text("writer\n")
            git("add", "writer.txt", cwd=checkout)
            git("commit", "-m", "writer", cwd=checkout)
            original_target = git("rev-parse", "HEAD", cwd=checkout)
            (seed / "other.txt").write_text("other\n")
            git("add", "other.txt")
            git("commit", "-m", "competing writer")
            git("push", "origin", "HEAD:main")

            wrapper_dir = root / "bin"
            wrapper_dir.mkdir()
            wrapper = wrapper_dir / "git"
            wrapper.write_text(f'''#!/bin/sh
if [ "$1" = push ]; then
  count=0
  [ ! -f "$PUSH_COUNT" ] || count=$(cat "$PUSH_COUNT")
  count=$((count + 1))
  echo "$count" > "$PUSH_COUNT"
  if [ "$count" -lt 3 ]; then exit 1; fi
  "{real_git}" "$@" || exit $?
  touch "$REMOTE_ACCEPTED"
  exit 1
fi
if [ "$1" = fetch ] && [ -f "$REMOTE_ACCEPTED" ]; then exit 1; fi
exec "{real_git}" "$@"
''')
            wrapper.chmod(0o755)
            timeout = wrapper_dir / "timeout"
            timeout.write_text('#!/bin/sh\n[ "$1" = 20s ] || exit 99\nshift\nexec "$@"\n')
            timeout.chmod(0o755)
            output = root / "commit-output"
            environment = {**git_env, "PATH": f"{wrapper_dir}{os.pathsep}{os.environ['PATH']}",
                           "GITHUB_OUTPUT": str(output), "PUSH_COUNT": str(root / "push-count"),
                           "REMOTE_ACCEPTED": str(root / "remote-accepted")}
            attempted = subprocess.run(["bash", "-e", "-c", textwrap.dedent(loop.group())],
                                       cwd=checkout, env=environment, text=True, capture_output=True,
                                       timeout=30)
            self.assertNotEqual(attempted.returncode, 0)
            self.assertEqual((root / "push-count").read_text().strip(), "3")
            self.assertTrue((root / "remote-accepted").exists())
            target = git("rev-parse", "HEAD", cwd=checkout)
            self.assertNotEqual(target, original_target)
            self.assertEqual(git("rev-parse", "refs/heads/main", cwd=remote), target)
            targets = [line.split("=", 1)[1] for line in output.read_text().splitlines()
                       if line.startswith("push_target=")]
            self.assertEqual(targets, [original_target, target, target])
            commit_values = dict(line.split("=", 1) for line in output.read_text().splitlines())
            self.assertEqual(commit_values, {"push_target": target})

            published_output = root / "published-output"
            confirmed = subprocess.run(["bash", "-e", "-c", verify], cwd=checkout,
                                       env={**git_env, "PATH": environment["PATH"],
                                            "GITHUB_OUTPUT": str(published_output),
                                            "PUSH_TARGET": commit_values["push_target"], "PUSH_ACK": ""},
                                       text=True, capture_output=True, timeout=30)
            self.assertEqual(confirmed.returncode, 0, confirmed.stderr)
            published_values = dict(line.split("=", 1) for line in published_output.read_text().splitlines())
            self.assertEqual(published_values, {"target_sha": target, "pushed": "true"})
            self.assertIn("pushed: ${{ steps.published.outputs.pushed }}", WORKFLOW)
            self.assertIn("target_sha: ${{ needs.ScheduledRun.outputs.target_sha }}", WORKFLOW)

            summary = root / "summary"
            outcomes = dict.fromkeys(STEPS, "success")
            outcomes["commit"] = "failure"
            report_env = {"STEP_OUTCOMES": " ".join(f"{key}={value}" for key, value in outcomes.items()),
                          "COMMITTED": "true", "PUSHED": published_values["pushed"],
                          "DEPLOYMENT_DEFERRED": "true", "RECORDED": "true",
                          "GITHUB_STEP_SUMMARY": str(summary)}
            with mock.patch.dict(os.environ, report_env):
                self.assertEqual(report_refresh_status.main(), 1)
            self.assertIn("Changes were pushed; deployment is pending", summary.read_text())
            self.assertIn("commit (failure)", summary.read_text())

            unknown_output = root / "unknown-output"
            unknown = subprocess.run(["bash", "-e", "-c", verify], cwd=checkout,
                                     env={**git_env, "PATH": environment["PATH"],
                                          "GITHUB_OUTPUT": str(unknown_output),
                                          "PUSH_TARGET": "b" * 40, "PUSH_ACK": ""},
                                     text=True, capture_output=True, timeout=30)
            self.assertNotEqual(unknown.returncode, 0)
            self.assertFalse(unknown_output.exists())

    def test_deferred_deployment_keeps_collection_and_cancellation_truthful(self):
        outcomes = dict.fromkeys(STEPS, "success")
        clean, title, detail = report_refresh_status.status(
            outcomes, False, True, True, deployment_deferred=True)
        self.assertTrue(clean)
        self.assertEqual(title, "Hourly collection complete; deployment pending")
        self.assertIn("deployment is pending in a separate job", detail)
        for changed, pushed, cancelled, expected in (
            ({"repository_metadata": "failure"}, True, False, "repository_metadata (failure)"),
            ({"archive_dispatch": "failure"}, True, False, "archive dispatch (failure)"),
            ({}, None, False, "commit push could not be verified"),
            ({"archive_dispatch": "skipped"}, True, True, "deployment skipped after cancellation"),
        ):
            with self.subTest(expected=expected):
                clean, title, detail = report_refresh_status.status(
                    {**outcomes, **changed}, False, True, pushed,
                    deployment_deferred=True, cancelled=cancelled)
                self.assertFalse(clean)
                self.assertIn(expected, detail)
                if expected == "archive dispatch (failure)":
                    self.assertEqual(title, "Hourly collection complete; archive dispatch failed")
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary"
            env = {"STEP_OUTCOMES": " ".join(f"{key}={value}" for key, value in outcomes.items()),
                   "COMMITTED": "true", "PUSHED": "", "DEPLOYMENT_DEFERRED": "true",
                   "RECORDED": "true", "GITHUB_STEP_SUMMARY": str(summary)}
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(report_refresh_status, "verified_push") as verify:
                self.assertEqual(report_refresh_status.main(), 1)
            verify.assert_not_called()
            self.assertIn("push is unverified", summary.read_text())
            cancelled_summary = Path(directory) / "cancelled-summary"
            with mock.patch.dict(os.environ, {**env, "CANCELLED": "true", "COMMIT_PUSHED": "true",
                                                "GITHUB_STEP_SUMMARY": str(cancelled_summary)}):
                self.assertEqual(report_refresh_status.main(), 1)
            self.assertIn("deployment was skipped after cancellation", cancelled_summary.read_text())
            self.assertNotIn("push is unverified", cancelled_summary.read_text())
            for cancelled, commit_pushed, published in (("true", "", "skipped"),
                                                         ("false", "true", "failure")):
                with self.subTest(cancelled=cancelled, commit_pushed=commit_pushed):
                    summary.unlink(missing_ok=True)
                    with mock.patch.dict(os.environ, {**env, "CANCELLED": cancelled,
                                                     "COMMIT_PUSHED": commit_pushed,
                                                     "STEP_OUTCOMES": env["STEP_OUTCOMES"] +
                                                     f" published={published}"}):
                        self.assertEqual(report_refresh_status.main(), 1)
                    self.assertIn("push is unverified", summary.read_text())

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

    def test_failed_pages_watch_rechecks_superseded_head(self):
        source = (ROOT / ".github/actions/deploy-site/action.yml").read_text()
        script = textwrap.dedent(source.split("      run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = root / "git"
            git.write_text('#!/bin/sh\n'
                           'if [ "$1" = rev-parse ]; then printf "%040d\\n" 0 | tr 0 a; exit 0; fi\n'
                           'count=0\n[ ! -f "$HEAD_READS" ] || count=$(cat "$HEAD_READS")\n'
                           'count=$((count + 1))\necho "$count" > "$HEAD_READS"\n'
                           'if [ "$count" -le 2 ]; then head=$(printf "%040d" 0 | tr 0 a); '
                           'else head=$(printf "%040d" 0 | tr 0 b); fi\n'
                           'printf "%s\\trefs/heads/main\\n" "$head"\n')
            git.chmod(0o755)
            gh = root / "gh"
            gh.write_text('#!/bin/sh\n'
                          'if [ "$1" = api ]; then echo 42; exit 0; fi\n'
                          'echo watch >> "$WATCH_CALLS"\necho "Pages build failed" >&2\nexit 1\n')
            gh.chmod(0o755)
            env = {**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                   "HEAD_READS": str(root / "head-reads"), "WATCH_CALLS": str(root / "watch-calls"),
                   "GITHUB_REPOSITORY": "0xMarcio/pocindex"}
            env.pop("JOB_STARTED", None)
            done = subprocess.run(["bash", "-e", "-c", script], cwd=root, env=env,
                                  text=True, capture_output=True, timeout=10)
            self.assertEqual(done.returncode, 1, done.stderr)
            self.assertIn("Pages deployment superseded", done.stdout)
            self.assertIn("main is " + "b" * 40, done.stdout)
            self.assertEqual((root / "head-reads").read_text().strip(), "3")
            self.assertEqual((root / "watch-calls").read_text().splitlines(), ["watch"])

    def test_transient_watch_error_retries_before_rechecking_remote_head(self):
        source = (ROOT / ".github/actions/deploy-site/action.yml").read_text()
        script = textwrap.dedent(source.split("      run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = root / "git"
            git.write_text('#!/bin/sh\n'
                           'if [ "$1" = rev-parse ]; then echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; exit 0; fi\n'
                           'if [ -f "$OUTAGE" ] && [ ! -f "$RECOVERED" ]; then exit 1; fi\n'
                           'printf "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\trefs/heads/main\\n"\n')
            git.chmod(0o755)
            gh = root / "gh"
            gh.write_text('#!/bin/sh\n'
                          'if [ "$1" = api ]; then echo 42; exit 0; fi\n'
                          'if [ ! -f "$OUTAGE" ]; then touch "$OUTAGE"; '
                          'echo "error connecting to GitHub" >&2; exit 1; fi\n'
                          'exit 0\n')
            gh.chmod(0o755)
            sleep = root / "sleep"
            sleep.write_text('#!/bin/sh\ntouch "$RECOVERED"\n')
            sleep.chmod(0o755)
            env = {**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                   "OUTAGE": str(root / "outage"), "RECOVERED": str(root / "recovered"),
                   "GITHUB_REPOSITORY": "0xMarcio/pocindex"}
            env.pop("JOB_STARTED", None)
            done = subprocess.run(["bash", "-e", "-c", script], cwd=root, env=env,
                                  text=True, capture_output=True, timeout=10)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertTrue((root / "recovered").exists())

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
