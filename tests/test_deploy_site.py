"""Getting a commit onto the site: which build is followed, and when to give up."""

import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import deploy_site

HEAD, OLD = "a" * 40, "b" * 40
SITE = "actions/workflows/site.yml"
REAL_RUN = subprocess.run


class DeployTests(unittest.TestCase):
    """GitHub is a list of site runs, newest last. Each question about a run brings it one state further."""

    def setUp(self):
        self.runs, self.outcomes, self.failures, self.started, self.clock = [], [], [], 0, 0
        self.enterContext(patch.dict(os.environ, {"GITHUB_REPOSITORY": "0xMarcio/pocindex"}))
        self.enterContext(patch.object(deploy_site.subprocess, "run", side_effect=self.gh))
        self.enterContext(patch.object(deploy_site.time, "sleep", side_effect=self.sleep))
        self.enterContext(patch.object(deploy_site.time, "monotonic", side_effect=lambda: self.clock))

    def sleep(self, seconds):
        self.clock += seconds
        self.assertLess(self.clock, 2 * deploy_site.WAIT, "it waits for ever")

    def site_run(self, *states, sha=HEAD, event="workflow_dispatch"):
        self.runs.append({"id": 100 + len(self.runs), "head_sha": sha, "event": event, "states": list(states)})

    def state(self, run):
        now = run["states"][0]
        ended = now in ("success", "failure", "cancelled")
        return {"id": run["id"], "head_sha": run["head_sha"], "event": run["event"],
                "status": "completed" if ended else now, "conclusion": now if ended else None}

    def gh(self, command, *, input, text, capture_output, timeout, check):
        self.assertEqual(command[:3] + command[5:], ["gh", "api", "--method"] + ["--input", "-"] * bool(input))
        method, path = command[3], command[4].removeprefix("repos/0xMarcio/pocindex/")
        failure = self.failures.pop(0)[1] if self.failures and self.failures[0][0] in path else None
        if method == "POST":
            self.assertEqual((path, json.loads(input)), (f"{SITE}/dispatches", {"ref": "main", "return_run_details": True}))
            self.started += 1
            if failure is None or self.outcomes:
                self.site_run("queued", "in_progress", self.outcomes.pop(0) if self.outcomes else "success")
            answer = {"workflow_run_id": 99 + len(self.runs)}
        elif path == "git/ref/heads/main":
            answer = {"object": {"sha": HEAD}}
        elif path == f"{SITE}/runs?branch=main&per_page=10":
            answer = {"workflow_runs": [self.state(run) for run in reversed(self.runs)]}
        else:
            run = next(run for run in self.runs if path == f"actions/runs/{run['id']}")
            if failure is None and len(run["states"]) > 1:
                run["states"].pop(0)
            answer = self.state(run)
        if failure:
            raise failure
        return subprocess.CompletedProcess(command, 0, json.dumps(answer), "")

    def deploy(self, *runs, outcomes=(), failures=()):
        self.runs, self.outcomes, self.failures, self.started, self.clock = [], list(outcomes), list(failures), 0, 0
        for states, options in runs:
            self.site_run(*states, **options)
        with redirect_stdout(StringIO()) as output:
            code = deploy_site.main()
        self.assertEqual(self.failures, [])
        return code, self.started, output.getvalue()

    def test_a_build_that_has_the_commit_is_followed(self):
        for states, options in ((["success"], {}), (["in_progress", "success"], {"event": "push"}),
                                (["queued", "in_progress", "success"], {}), (["pending", "queued", "success"], {"sha": OLD})):
            with self.subTest(states=states, **options):
                code, started, output = self.deploy((states, options))
                self.assertEqual((code, started), (0, 0))
                self.assertIn("https://github.com/0xMarcio/pocindex/actions/runs/100\n", output)

    def test_anything_else_starts_a_build(self):
        for newest in ([], *([([state], {"sha": OLD})] for state in ("queued", "in_progress", "waiting", "success")),
                       [(["failure"], {})], [(["cancelled"], {})], [(["pending"], {"event": "pull_request"})]):
            with self.subTest(newest=newest):
                self.assertEqual(self.deploy(*newest)[:2], (0, 1))

    def test_a_build_that_fails_gets_one_more_try(self):
        code, started, output = self.deploy(outcomes=["failure"])
        self.assertEqual((code, started), (0, 2))
        self.assertIn("::warning::https://github.com/0xMarcio/pocindex/actions/runs/100 ended as failure\n", output)
        code, started, output = self.deploy(outcomes=["failure", "failure"])
        self.assertEqual((code, started), (1, 2))
        self.assertIn("::error::The site was not published in two tries\n", output)

    def test_a_start_without_an_answer_is_looked_for_before_the_next(self):
        lost = [("dispatches", subprocess.TimeoutExpired("gh", 60))]
        self.assertEqual(self.deploy(failures=lost, outcomes=["success"])[:2], (0, 1))
        self.assertEqual(self.deploy(failures=lost)[:2], (0, 2))
        self.assertEqual(self.deploy(failures=lost * 2)[:2], (1, 2))

    def test_questions_are_repeated_until_the_time_is_up(self):
        unknown = subprocess.CalledProcessError(1, "gh", stderr="gh: Not Found (HTTP 404)\n")
        for path in ("git/ref", "runs?", "runs/100"):
            with self.subTest(path=path):
                code, started, output = self.deploy(failures=[(path, unknown)] * 9)
                self.assertEqual((code, started), (0, 1))
                self.assertIn("gh: Not Found (HTTP 404)\n", output)
        with self.assertRaisesRegex(RuntimeError, "GET git/ref/heads/main: gh: Not Found"):
            self.deploy(failures=[("git/ref", unknown)] * 1000)
        self.assertLess(self.clock, 85 * 60)
        self.assertEqual(self.started, 0)

    def test_waiting_has_an_end(self):
        code, started, output = self.deploy((["in_progress"], {}))
        self.assertEqual((code, started), (1, 0))
        self.assertIn("runs/100 after 80 minutes in all\n", output)
        self.assertLess(self.clock, 82 * 60)

    def test_a_run_on_main_takes_its_newest_commit_and_any_other_its_own(self):
        script = (ROOT / ".github/workflows/site.yml").read_text().split("        id: commit\n        run: |\n")[1].split("\n\n")[0]
        with tempfile.TemporaryDirectory() as folder:
            def git(*command):
                return REAL_RUN(["git", "-C", folder, "-c", "user.name=t", "-c", "user.email=t@t", *command],
                                check=True, capture_output=True, text=True).stdout.strip()
            git("init", "-q", "-b", "main", "site")
            git("-C", "site", "commit", "-q", "--allow-empty", "-m", "newest")
            newest = git("-C", "site", "rev-parse", "HEAD")
            for ref, repository, picked in (("refs/heads/main", "site", newest), ("refs/pull/1/merge", "site", OLD),
                                            ("refs/heads/main", "missing", None)):
                with self.subTest(ref=ref, repository=repository):
                    output = Path(folder, "output")
                    output.write_text("")
                    done = REAL_RUN(["bash", "-e", "-c", textwrap.dedent(script)], capture_output=True, env={
                        **os.environ, "GITHUB_SHA": OLD, "GITHUB_REF": ref, "GITHUB_SERVER_URL": folder,
                        "GITHUB_REPOSITORY": repository, "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": os.devnull})
                    self.assertEqual((done.returncode == 0, output.read_text()),
                                     (picked is not None, f"sha={picked}\n" if picked else ""))

    def test_builds_take_turns_and_nothing_untested_is_published(self):
        workflow = (ROOT / ".github/workflows/site.yml").read_text()
        self.assertIn("\nconcurrency:\n  group: ${{ github.event_name == 'pull_request' && format('site-pr-{0}', github.event.pull_request.number)"
                      " || 'pages' }}\n  queue: max\n  cancel-in-progress: false\n", workflow)
        commit, test, build, deploy, announce = re.split(r"\n  (?:test|build|deploy|announce):\n", workflow.split("\njobs:\n")[1])
        self.assertIn("      sha: ${{ steps.commit.outputs.sha }}\n", commit)
        for job, needs in ((test, "commit"), (build, "commit"), (announce, "[commit, deploy]")):
            self.assertTrue(job.startswith(f"    needs: {needs}\n"))
            self.assertIn("uses: actions/checkout@v7\n        with:\n          ref: ${{ needs.commit.outputs.sha }}\n", job)
        self.assertIn("python3 -m unittest discover -s tests --buffer\n          node --test tests/test_*.js\n", test)
        self.assertTrue(deploy.startswith("    needs: [test, build]\n"))
        self.assertIn("uses: actions/deploy-pages@", deploy)
        # A run that skips a job on main would end as a success without a new site.
        for job in (commit, test, deploy):
            self.assertNotIn("\n    if:", job)
        self.assertIn("\n    if: github.ref == 'refs/heads/main'\n", build)
        self.assertIn("\n    continue-on-error: true\n", announce)
        waits = (ROOT / ".github/workflows/deploy_committed_site.yml").read_text()
        self.assertIn("      group: site-watches\n      queue: max\n", waits)
        self.assertIn("run: python3 scripts/deploy_site.py", waits)
        self.assertLess(deploy_site.WAIT / 60 + 5, int(re.search(r"timeout-minutes: (\d+)", waits)[1]))


if __name__ == "__main__":
    unittest.main()
