"""How an hourly run ends, and when it counts as a complete update."""

import json
import os
import re
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import record_full_refresh
import report_refresh_status as report
import update_cves

WORKFLOW = (ROOT / ".github/workflows/hot_cves.yml").read_text()
NOW = datetime(2026, 12, 23, 10, 40, tzinfo=timezone.utc)
REPORTED = re.findall(r"^            (\w+)=\$\{\{ steps\.\1\.outcome \}\}$", WORKFLOW, re.M)
FINE = dict.fromkeys(REPORTED, "success")


class RecordTests(unittest.TestCase):
    def record(self, state, outstanding=()):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            path.write_text(json.dumps({"years": {}, "pending": {}, "refreshed": "2026-12-23T08:00:00Z", **state}))
            with mock.patch.object(update_cves, "DISCOVERY_STATE_FILE", path), \
                    mock.patch.object(record_full_refresh.sync_repo_metadata,
                                      "outstanding_repository_metadata", return_value=set(outstanding)):
                return record_full_refresh.record(NOW), json.loads(path.read_text())["refreshed"]

    def test_only_a_run_without_gaps_moves_the_time(self):
        whole = {"readme": "2026-12-23T09:30:00+00:00", "readme_current": "2026-12-23T10:30:00+00:00"}
        behind = {**whole, "readme": "2026-12-23T06:00:00+00:00"}
        self.assertEqual(self.record(whole), ([], "2026-12-23T10:40:00Z"))
        self.assertEqual(self.record(behind), (["readmes"], "2026-12-23T08:00:00Z"))
        self.assertEqual(self.record(whole, {"owner/poc"}), (["stars"], "2026-12-23T08:00:00Z"))
        self.assertEqual(self.record(behind, {"owner/poc"})[0], ["readmes", "stars"])


class StatusTests(unittest.TestCase):
    def status(self, *, hours=1.0, gaps=(), **outcomes):
        return report.status({**FINE, **outcomes}, list(gaps), NOW - timedelta(hours=hours), NOW)

    def test_the_workflow_reports_every_step_that_can_fail(self):
        steps = WORKFLOW.split("      - name: Say what is missing")[0]
        self.assertEqual(REPORTED, [name for name in re.findall(r"^        id: (\w+)$", steps, re.M)
                                    if name not in ("checkout", "python")])
        self.assertLess(set(report.REPEATED), set(REPORTED))
        gate = steps.split("        id: complete\n", 1)[1].split("        run:", 1)[0]
        self.assertEqual(sorted(re.findall(r"steps\.(\w+)\.outcome == 'success'", gate)),
                         sorted(set(report.REPEATED) - {"archive"}))

    def test_a_complete_run_says_so(self):
        self.assertEqual(self.status(), ("", "Complete"))

    def test_a_missing_source_is_a_warning_until_three_hours_have_passed(self):
        late = {"readmes": "failure", "complete": "skipped"}
        self.assertEqual(self.status(**late), ("warning", "The next run makes up for: README search"))
        self.assertEqual(self.status(hours=3, **late)[0], "warning")
        self.assertEqual(self.status(hours=3 + 1 / 3600, **late),
                         ("error", "Nothing complete for more than three hours. Missing now: README search"))
        self.assertEqual(report.status({**FINE, **late}, [], None, NOW)[0], "error")
        self.assertEqual(self.status(gaps=["stars"])[0], "warning")
        self.assertEqual(self.status(gaps=["stars"], stars="failure", complete="skipped"),
                         ("warning", "The next run makes up for: stars and dead repositories"))

    def test_any_other_step_that_did_not_succeed_is_an_error(self):
        for name in set(REPORTED) - set(report.REPEATED):
            for outcome in ("failure", "cancelled", "skipped", ""):
                with self.subTest(name=name, outcome=outcome):
                    self.assertEqual(self.status(**{name: outcome}), ("error", f"Failed: {name}"))
        self.assertEqual(self.status(archive="failure"), ("warning", "The next run makes up for: the Wayback Machine"))
        self.assertEqual(self.status(archive="failure", complete="failure")[0], "error")
        self.assertEqual(self.status(lists="failure", complete="skipped", push="failure"),
                         ("error", "Failed: push, Just landed and Trending"))
        self.assertEqual(self.status(unknown="failure")[0], "error")

    def test_exit_code_and_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            state, summary = Path(directory) / "state.json", Path(directory) / "summary"
            for refreshed, code in ((datetime.now(timezone.utc) - timedelta(hours=1), 0),
                                    (datetime.now(timezone.utc) - timedelta(hours=4), 1)):
                state.write_text(json.dumps({"refreshed": refreshed.isoformat()}))
                outcomes = {**FINE, "stars": "failure", "complete": "skipped"}
                env = {"STEP_OUTCOMES": " ".join(f"{name}={value}" for name, value in outcomes.items()),
                       "GAPS": "", "GITHUB_STEP_SUMMARY": str(summary)}
                with self.subTest(code=code), mock.patch.dict(os.environ, env), \
                        mock.patch.object(report, "STATE", state):
                    self.assertEqual(report.main(), code)
                    self.assertIn("stars and dead repositories", summary.read_text())


if __name__ == "__main__":
    unittest.main()
