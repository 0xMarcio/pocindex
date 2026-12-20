"""Exercise the hourly job's marker and final status without running its data jobs."""

import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from datetime import UTC, datetime
from pathlib import Path

WORKFLOW = (Path(__file__).resolve().parents[1] / ".github/workflows/hot_cves.yml").read_text()


def step(name):
    return WORKFLOW.split(f"      - name: {name}\n", 1)[1].split("\n      - name:", 1)[0]


class RefreshReportingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.output = self.root / "output"
        self.summary = self.root / "summary"

    def run_step(self, source, **env):
        script = textwrap.dedent(source.split("run: |\n", 1)[1])
        return subprocess.run(
            ["bash", "-e", "-c", script], check=False, cwd=self.root, timeout=10,
            env=dict(PATH=os.environ["PATH"], GITHUB_OUTPUT=str(self.output),
                     GITHUB_STEP_SUMMARY=str(self.summary), **env),
            capture_output=True, text=True)

    def run_marker(self, contiguous):
        marker = step("Record the last complete hourly refresh")
        self.assertIn("id: refresh\n", marker)
        self.output.touch()
        (self.root / "scripts").mkdir()
        (self.root / "scripts/update_cves.py").write_text(
            "import json\n"
            "from pathlib import Path\n"
            "def load_discovery_state(): return {'other': 'kept'}\n"
            f"def readme_coverage_is_contiguous(state): return {contiguous}\n"
            "def write_discovery_state(state): Path('state.json').write_text(json.dumps(state))\n")
        return self.run_step(marker, TZ="Etc/GMT-14")

    def test_gap_skips_timestamp_and_fails_only_the_final_report(self):
        result = self.run_marker(contiguous=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "state.json").exists())
        output = self.output.read_text().strip()
        self.assertEqual(output, "coverage_gap=true")

        report = step("Report hourly refresh status")
        self.assertIn("if: ${{ !cancelled() }}\n", report)
        self.assertIn("COVERAGE_GAP: ${{ steps.refresh.outputs.coverage_gap }}", report)
        result = self.run_step(report, OUTCOMES="pending=success ingest=success refresh=success",
                               COVERAGE_GAP=output.removeprefix("coverage_gap="), PUSHED="true")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("::error title=Incomplete hourly refresh::", result.stdout)
        for message in (result.stdout, self.summary.read_text()):
            self.assertIn("README coverage has a gap", message)
            self.assertIn("No new full refresh time was recorded", message)
            self.assertIn("What this run did produce was pushed.", message)
            self.assertNotIn("Failed:", message)
            self.assertNotIn("failed step", message)

    def test_complete_refresh_records_timestamp_without_a_gap(self):
        before = datetime.now(UTC).replace(microsecond=0)
        result = self.run_marker(contiguous=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        saved = json.loads((self.root / "state.json").read_text())
        stamp = saved.pop("refreshed")
        self.assertEqual(saved, {"other": "kept"})
        self.assertRegex(stamp, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        recorded = datetime.fromisoformat(stamp)
        self.assertLessEqual(before, recorded)
        self.assertLessEqual(recorded, datetime.now(UTC))
        self.assertEqual(self.output.read_text(), "")
        result = self.run_step(step("Report hourly refresh status"), OUTCOMES="ingest=success refresh=success",
                               COVERAGE_GAP="", PUSHED="true")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.summary.exists())

    def test_marker_write_failure_appears_in_summary(self):
        (self.root / "state.json").mkdir()
        result = self.run_marker(contiguous=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("IsADirectoryError", result.stderr)
        result = self.run_step(step("Report hourly refresh status"), OUTCOMES="ingest=success refresh=failure",
                               COVERAGE_GAP="", PUSHED="")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Failed: refresh.", self.summary.read_text())

    def test_failed_stages_are_reported_when_marker_was_skipped(self):
        report = step("Report hourly refresh status")
        for stage in ("pending", "discovery", "readme_discovery", "repository_metadata", "trending", "ingest", "refresh"):
            self.assertIn(stage + "=${{ steps." + stage + ".outcome }}", report)
        self.assertIn("PUSHED: ${{ steps.commit.outputs.pushed }}", report)
        result = self.run_step(report, OUTCOMES="pending=failure trending=failure ingest=skipped refresh=skipped",
                               COVERAGE_GAP="", PUSHED="")
        self.assertEqual(result.returncode, 1, result.stderr)
        for message in (result.stdout, self.summary.read_text()):
            self.assertIn("Failed: pending trending.", message)
            self.assertIn("See the failed step logs.", message)
            self.assertIn("Nothing new was pushed.", message)
