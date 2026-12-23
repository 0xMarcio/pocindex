"""The issue about a stale site: opened once, closed when the site is fresh again."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import monitor_freshness as monitor


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory())) / "state.json"
        self.state.write_text(json.dumps({"refreshed": "2026-12-23T05:36:01+00:00"}))
        self.enterContext(mock.patch.object(monitor, "STATE", self.state))
        self.enterContext(mock.patch.object(monitor.time, "sleep"))
        self.enterContext(mock.patch.dict(os.environ, {"GITHUB_WORKFLOW_REF": monitor.WORKFLOW}))

    def run_monitor(self, *answers, issues=()):
        """Run it against what the site answers, one after the other, and the open issues."""
        calls = []

        def run(command, **_):
            calls.append(command[3:])
            return subprocess.CompletedProcess(command, 0, json.dumps(list(issues) if command[3] == "GET" else {}), "")

        replies = [answer if isinstance(answer, Exception) else
                   mock.MagicMock(__enter__=lambda reply, answer=answer: mock.Mock(
                       read=lambda *_: json.dumps(answer).encode())) for answer in answers]
        with mock.patch.object(monitor.urllib.request, "urlopen", side_effect=replies), \
                mock.patch.object(monitor.subprocess, "run", side_effect=run):
            code = monitor.main()
        return code, [call for call in calls if call[0] != "GET"]

    @staticmethod
    def site(hours):
        return {"refreshed": (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat().replace("+00:00", "Z")}

    ISSUE = {"number": 7, "body": f"{monitor.MARKER}\nold"}
    OTHER = {"number": 8, "body": None}

    def test_a_fresh_site_closes_its_own_issue_and_no_other(self):
        self.assertEqual(self.run_monitor(self.site(2.9)), (0, []))
        code, calls = self.run_monitor(self.site(1), issues=[self.OTHER, self.ISSUE])
        self.assertEqual(code, 0)
        self.assertEqual(calls, [["PATCH", f"repos/{monitor.SLUG}/issues/7", "-f", "state=closed"]])

    def test_a_stale_site_has_one_issue_that_says_which_half_is_stuck(self):
        code, calls = self.run_monitor(self.site(3.1), issues=[self.OTHER])
        self.assertEqual((code, len(calls), calls[0][:2]), (1, 1, ["POST", f"repos/{monitor.SLUG}/issues"]))
        body = next(field for field in calls[0] if field.startswith("body="))
        self.assertIn(monitor.MARKER, body)
        self.assertIn("Last complete data on main: 2026-12-23 05:36 UTC", body)
        self.assertRegex(body, r"Last complete data on the site: \d{4}-\d\d-\d\d \d\d:\d\d UTC")
        self.assertEqual(self.run_monitor(self.site(3.1), issues=[self.ISSUE]), (1, []))

    def test_one_failed_read_is_tried_again_and_three_count_as_stale(self):
        down = OSError("connection refused")
        self.assertEqual(self.run_monitor(down, {"items": []}, self.site(1)), (0, []))
        code, calls = self.run_monitor(down, down, down)
        self.assertEqual((code, len(calls)), (1, 1))
        self.assertIn("connection refused", " ".join(calls[0]))

    def test_the_issue_opens_without_the_time_on_main(self):
        self.state.write_text("{}")
        self.assertIn("Last complete data on main: unknown (KeyError", " ".join(self.run_monitor(self.site(4))[1][0]))
        self.state.unlink()
        self.assertIn("Last complete data on main: unknown (FileNotFoundError", " ".join(self.run_monitor(self.site(4))[1][0]))
        self.assertEqual(self.run_monitor(self.site(1), issues=[self.ISSUE])[0], 0)

    def test_the_workflow_checks_out_what_the_script_reads(self):
        workflow = (ROOT / ".github/workflows/monitor_freshness.yml").read_text()
        checkout = workflow.split("sparse-checkout: |\n", 1)[1].split("sparse-checkout-cone-mode: false", 1)[0].split()
        self.assertEqual(checkout, ["scripts/", "index/github_discovery_state.json"])
        self.assertIn('/ "index" / "github_discovery_state.json"', Path(monitor.__file__).read_text())

    def test_only_the_workflow_on_main_touches_the_issue(self):
        for ref in ("", monitor.WORKFLOW.replace("heads/main", "heads/other"), "someone/fork/x.yml@refs/heads/main"):
            with self.subTest(ref=ref), mock.patch.dict(os.environ, {"GITHUB_WORKFLOW_REF": ref}):
                self.assertEqual(self.run_monitor(self.site(9)), (2, []))


if __name__ == "__main__":
    unittest.main()
