"""The workflows call each other by name, and all write to main through one script."""

import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = {path.name: path.read_text() for path in (ROOT / ".github/workflows").glob("*.yml")}
PUSH = ROOT / ".github/actions/push/push.sh"
WRITERS = {name: text for name, text in WORKFLOWS.items() if "uses: ./.github/actions/push" in text}


class NameTests(unittest.TestCase):
    def test_every_workflow_that_another_one_names_exists(self):
        titles = {re.match(r"name: (.+)", text)[1] for text in WORKFLOWS.values()}
        self.assertEqual(len(titles), len(WORKFLOWS))
        for name, text in WORKFLOWS.items():
            with self.subTest(workflow=name):
                for quoted in re.findall(r"workflows: \[(.+)\]", text):
                    self.assertLessEqual(set(re.findall(r"'([^']+)'", quoted)), titles)
                called = re.findall(r"gh workflow run (\S+)|--workflow (\S+)|workflows/(\S+\.yml)", text)
                self.assertLessEqual({file for group in called for file in group if file}, set(WORKFLOWS))

    def test_everything_that_writes_to_main_waits_its_turn_and_hands_on_its_commit(self):
        self.assertEqual(len(WRITERS), 9)
        for name, text in WRITERS.items():
            with self.subTest(workflow=name):
                writer, deploy = text.split("\n  deploy:\n")
                writer = writer.rsplit("\n    outputs:\n", 1)[1]
                self.assertIn("group: repository-updates\n      queue: max\n      cancel-in-progress: false", writer)
                self.assertNotIn("repository-updates", deploy)
                for output in ("pushed", "target_sha"):
                    self.assertIn(f"{output}: ${{{{ steps.push.outputs.{output} }}}}", writer)
                job = re.search(r"needs: (\w+)", deploy)[1]
                self.assertIn(f"!cancelled() && needs.{job}.outputs.pushed == 'true'", deploy)
                self.assertIn(f"target_sha: ${{{{ needs.{job}.outputs.target_sha }}}}", deploy)
                self.assertNotIn("git push", text)


class PushTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                    "GITHUB_OUTPUT": str(self.root / "output"), "MESSAGE": "New PoCs", "PATHS": "data\n more/"}
        self.remote = self.root / "remote.git"
        self.git(self.root, "init", "-q", "--bare", "-b", "main", str(self.remote))
        self.ours, self.theirs = self.root / "ours", self.root / "theirs"
        self.git(self.root, "clone", "-q", str(self.remote), str(self.ours))
        self.change(self.ours, "data", "one")
        (self.ours / "more").mkdir()
        self.change(self.ours, "more/file", "one")
        self.git(self.ours, "push", "-q", "origin", "HEAD:main")
        self.git(self.root, "clone", "-q", str(self.remote), str(self.theirs))

    def git(self, directory, *args):
        return subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
                              cwd=directory, env=self.env, text=True, capture_output=True, timeout=20, check=True).stdout.strip()

    def change(self, directory, file, text):
        (directory / file).write_text(text)
        self.git(directory, "add", file)
        self.git(directory, "commit", "-qm", file)

    def push(self, **wrapper):
        """Run the script, with git commands that fail as given: name -> what to do instead."""
        if wrapper:
            real, tools = shutil.which("git"), self.root / "bin"
            tools.mkdir()
            cases = "\n".join(f'  {name}) {action.format(git=real)} ;;' for name, action in wrapper.items())
            (tools / "git").write_text(f'#!/bin/sh\ncase "$1" in\n{cases}\nesac\nexec "{real}" "$@"\n')
            (tools / "git").chmod(0o755)
            self.env["PATH"] = f"{tools}{os.pathsep}{os.environ['PATH']}"
        done = subprocess.run(["bash", str(PUSH)], cwd=self.ours, env=self.env, text=True, capture_output=True, timeout=30)
        output = self.root / "output"
        return done, dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}

    def published(self):
        return self.git(self.remote, "rev-parse", "main")

    def test_commits_only_the_given_paths_and_hands_on_the_commit(self):
        for file in ("data", "more/file", "other"):
            (self.ours / file).write_text("two")
        done, output = self.push()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(output, {"pushed": "true", "target_sha": self.published()})
        self.assertEqual(self.git(self.remote, "show", "--format=%an %s", "--name-only", "main").split("\n\n")[1],
                         "data\nmore/file")
        self.assertRegex(self.git(self.remote, "log", "-1", "--format=%an: %s", "main"),
                         r"^CVE-BOT: New PoCs \d{4}-\d\d-\d\d \d\d:\d\d$")

    def test_nothing_to_commit_is_no_push(self):
        before = self.published()
        done, output = self.push()
        self.assertEqual((done.returncode, output, self.published()), (0, {}, before))

    def test_a_rejected_push_goes_on_top_of_what_landed_first(self):
        (self.ours / "data").write_text("two")
        self.change(self.theirs, "theirs", "first")
        self.git(self.theirs, "push", "-q", "origin", "HEAD:main")
        done, output = self.push()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(output, {"pushed": "true", "target_sha": self.published()})
        self.assertEqual(self.git(self.remote, "log", "--format=%s", "-2", "main").splitlines()[1], "theirs")

    def test_a_push_that_arrived_without_an_answer_is_not_repeated(self):
        for fetch in ("exit 1", ":"):
            with self.subTest(fetch=fetch):
                (self.ours / "data").write_text(fetch)
                shutil.rmtree(self.root / "bin", ignore_errors=True)
                done, output = self.push(push='echo push >> "$PWD/../calls"; "{git}" "$@"; exit 1', fetch=fetch)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(output["target_sha"], self.published())
                self.assertEqual((self.root / "calls").read_text(), "push\n")
                (self.root / "calls").unlink()

    def test_a_push_that_never_arrives_fails(self):
        (self.ours / "data").write_text("two")
        before = self.published()
        done, output = self.push(push="exit 1")
        self.assertEqual((done.returncode, output, self.published()), (1, {}, before))


class TimerTests(unittest.TestCase):
    """pacemaker.yml: each run starts the hour's runs and its own successor."""

    def run_timer(self, *, next_link="", search="completed", failing=""):
        script = textwrap.dedent(WORKFLOWS["pacemaker.yml"].split("        run: |\n", 1)[1])
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        tools = {
            "gh": 'echo "$@" >> "$CALLS"\n'
                  'case " $FAILING " in *" $2 $3 "*|*" $2 $4 "*) exit 1;; esac\n'
                  'case "$*" in\n'
                  '  "run list --workflow pacemaker.yml "*) echo "$NEXT_LINK";;\n'
                  '  "run list --workflow hot_cves.yml "*) echo 7;;\n'
                  '  "run view 7 "*) echo "$SEARCH";;\n'
                  'esac',
            "sleep": "exit 0",
            "timeout": 'shift; exec "$@"',
        }
        for name, body in tools.items():
            (root / name).write_text(f"#!/bin/sh\n{body}\n")
            (root / name).chmod(0o755)
        (root / "calls").touch()
        done = subprocess.run(["bash", "-e", "-c", script], capture_output=True, text=True, timeout=10,
                              env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}", "CALLS": str(root / "calls"),
                                   "NEXT_LINK": next_link, "SEARCH": search, "FAILING": failing, "GITHUB_RUN_ID": "100"})
        started = re.findall(r"workflow run (\S+)", (root / "calls").read_text())
        return done.returncode, started, done.stdout

    def test_starts_its_successor_the_search_and_the_check(self):
        for search in ("completed", "in_progress", ""):
            with self.subTest(search=search):
                self.assertEqual(self.run_timer(search=search)[:2], (0, ["pacemaker.yml", "hot_cves.yml", "monitor_freshness.yml"]))

    def test_a_search_that_still_waits_is_enough(self):
        for search in ("queued", "pending", "waiting"):
            with self.subTest(search=search):
                self.assertEqual(self.run_timer(search=search)[:2], (0, ["pacemaker.yml", "monitor_freshness.yml"]))

    def test_steps_aside_for_a_newer_link(self):
        self.assertEqual(self.run_timer(next_link="101")[:2], (0, []))

    def test_starts_the_search_when_github_does_not_answer(self):
        for failing in ("list pacemaker.yml", "list hot_cves.yml", "view 7"):
            with self.subTest(failing=failing):
                code, started, output = self.run_timer(failing=failing, search="queued" if "pacemaker" not in failing else "completed")
                self.assertEqual((code, started), (0, ["pacemaker.yml", "hot_cves.yml", "monitor_freshness.yml"]))
                self.assertIn("::warning::Could not", output)

    def test_goes_on_after_a_failed_start_and_ends_red(self):
        for failing, started in (("run hot_cves.yml", 3), ("run monitor_freshness.yml", 3), ("run pacemaker.yml", 5)):
            with self.subTest(failing=failing):
                code, calls, _ = self.run_timer(failing=failing)
                self.assertEqual((code, len(calls)), (1, started))
                self.assertLessEqual({"hot_cves.yml", "monitor_freshness.yml"}, set(calls))


if __name__ == "__main__":
    unittest.main()
