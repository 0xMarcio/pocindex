"""Keep publication watches outside the serialized repository writers."""

import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
WRITERS = {
    "archive_pocs": "publish",
    "audit_poc_links": "audit",
    "sync_collections": "sync",
    "sync_cve_pocs": "sync",
    "sync_exploits": "ScheduledRun",
    "sync_metadata": "sync",
    "sync_nuclei": "ScheduledRun",
    "sync_pocingithub": "sync",
}
PARTIAL_REPORTS = {
    "audit_poc_links": "Report incomplete link audit or KEV refresh",
    "sync_cve_pocs": "Report incomplete daily sync",
    "sync_metadata": "Report incomplete metadata refresh",
    "sync_pocingithub": "Report incomplete candidate refresh",
}


def job(source: str, name: str) -> str:
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [A-Za-z][\w-]*:\n|\Z)", source)
    if not match:
        raise AssertionError(f"Missing {name} job")
    return match.group(1)


def git(directory: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=directory, text=True,
                                   stderr=subprocess.PIPE, timeout=20).strip()


class WriterDeploymentTests(unittest.TestCase):
    def test_only_writers_hold_the_repository_lock(self):
        for workflow, writer_name in WRITERS.items():
            with self.subTest(workflow=workflow):
                source = (ROOT / ".github/workflows" / f"{workflow}.yml").read_text()
                self.assertNotIn("\nconcurrency:\n", source)
                writer, deploy = job(source, writer_name), job(source, "deploy")
                self.assertIn("    concurrency:\n      group: repository-updates\n"
                              "      queue: max\n      cancel-in-progress: false\n", writer)
                writer_lines = writer.splitlines()
                output_index = writer_lines.index("    outputs:")
                self.assertEqual(writer_lines[output_index + 1:output_index + 3], [
                    "      pushed: ${{ steps.commit.outputs.pushed }}",
                    "      target_sha: ${{ steps.commit.outputs.target_sha }}",
                ])
                self.assertNotIn("group: repository-updates", deploy)
                self.assertIn(f"needs: {writer_name}", deploy)
                self.assertIn(f"    if: ${{{{ !cancelled() && needs.{writer_name}.outputs.pushed == 'true' }}}}",
                              deploy.splitlines())
                self.assertIn("uses: ./.github/workflows/deploy_committed_site.yml", deploy)
                self.assertIn(f"target_sha: ${{{{ needs.{writer_name}.outputs.target_sha }}}}", deploy)
                self.assertLess(writer.index("if git diff --cached --quiet"),
                                writer.index("for attempt in 1 2 3; do"))
                if workflow in PARTIAL_REPORTS:
                    self.assertLess(writer.index("id: commit"),
                                    writer.index(PARTIAL_REPORTS[workflow]))
                    self.assertIn("        if:", writer.split(PARTIAL_REPORTS[workflow], 1)[1])
                if workflow == "archive_pocs":
                    self.assertIn("group: wayback-captures", job(source, "capture"))
                    self.assertIn("if: always() && needs.capture.result != 'skipped'", writer)

    def test_retry_hands_the_rebased_pushed_sha_to_deployment(self):
        for workflow, writer_name in WRITERS.items():
            with (self.subTest(workflow=workflow),
                  tempfile.TemporaryDirectory() as directory,
                  mock.patch.dict(os.environ, {"GIT_CONFIG_NOSYSTEM": "1",
                                               "GIT_CONFIG_GLOBAL": os.devnull})):
                source = (ROOT / ".github/workflows" / f"{workflow}.yml").read_text()
                writer = job(source, writer_name)
                loop = re.search(r"(?ms)^          for attempt in 1 2 3; do\n.*?"
                                 r"^          done\n          exit 1", writer)
                self.assertIsNotNone(loop)
                remote = Path(directory) / "remote.git"
                seed = Path(directory) / "seed"
                seed.mkdir()
                git(seed, "init", "-b", "main")
                git(seed, "config", "user.name", "Test")
                git(seed, "config", "user.email", "test@example.com")
                (seed / "base.txt").write_text("base\n")
                git(seed, "add", "base.txt")
                git(seed, "commit", "-m", "base")
                git(seed, "init", "--bare", str(remote))
                git(seed, "remote", "add", "origin", str(remote))
                git(seed, "push", "-u", "origin", "main")
                writer_checkout, competing = Path(directory) / "writer", Path(directory) / "competing"
                git(seed, "clone", "--branch", "main", str(remote), str(writer_checkout))
                git(seed, "clone", "--branch", "main", str(remote), str(competing))
                for checkout in (writer_checkout, competing):
                    git(checkout, "config", "user.name", "Test")
                    git(checkout, "config", "user.email", "test@example.com")
                (writer_checkout / "writer.txt").write_text("writer\n")
                git(writer_checkout, "add", "writer.txt")
                git(writer_checkout, "commit", "-m", "writer")
                original_sha = git(writer_checkout, "rev-parse", "HEAD")
                (competing / "other.txt").write_text("other\n")
                git(competing, "add", "other.txt")
                git(competing, "commit", "-m", "other")
                git(competing, "push", "origin", "HEAD:main")
                output = Path(directory) / "output"
                result = subprocess.run(["bash", "-e", "-c", textwrap.dedent(loop.group())],
                                        cwd=writer_checkout, text=True, capture_output=True,
                                        env={**os.environ, "GITHUB_OUTPUT": str(output)}, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                values = dict(line.split("=", 1) for line in output.read_text().splitlines())
                pushed_sha = git(writer_checkout, "rev-parse", "HEAD")
                self.assertNotEqual(pushed_sha, original_sha)
                self.assertEqual(values, {"target_sha": pushed_sha, "pushed": "true"})
                self.assertEqual(git(remote, "rev-parse", "refs/heads/main"), pushed_sha)
                (writer_checkout / "ack.txt").write_text("ack\n")
                git(writer_checkout, "add", "ack.txt")
                git(writer_checkout, "commit", "-m", "lost acknowledgement")
                git_bin = Path(directory) / "bin"
                git_bin.mkdir()
                real_git = shutil.which("git")
                self.assertIsNotNone(real_git)
                wrapper = git_bin / "git"
                wrapper.write_text(f'#!/bin/sh\nprintf "%s\\n" "$1" >> "$GIT_COMMAND_LOG"\n'
                                   f'if [ "$1" = push ] && [ -f "$SIMULATE_LOST_ACK" ]; then\n'
                                   f'  rm "$SIMULATE_LOST_ACK"\n  "{real_git}" "$@" || exit $?\n  exit 1\nfi\n'
                                   f'exec "{real_git}" "$@"\n')
                wrapper.chmod(0o755)
                flag = Path(directory) / "lost-ack"
                flag.touch()
                ack_output = Path(directory) / "ack-output"
                command_log = Path(directory) / "git-commands"
                ack_result = subprocess.run(["bash", "-e", "-c", textwrap.dedent(loop.group())],
                                            cwd=writer_checkout, text=True, capture_output=True,
                                            env={**os.environ, "GITHUB_OUTPUT": str(ack_output),
                                                 "SIMULATE_LOST_ACK": str(flag),
                                                 "GIT_COMMAND_LOG": str(command_log),
                                                 "PATH": f"{git_bin}{os.pathsep}{os.environ['PATH']}"},
                                            timeout=30)
                self.assertEqual(ack_result.returncode, 0, ack_result.stderr)
                commands = command_log.read_text().splitlines()
                self.assertEqual(commands.count("push"), 1)
                self.assertEqual(commands.count("rebase"), 0)
                self.assertNotIn("replaying", ack_result.stdout)
                ack_sha = git(writer_checkout, "rev-parse", "HEAD")
                self.assertEqual(dict(line.split("=", 1) for line in ack_output.read_text().splitlines()),
                                 {"target_sha": ack_sha, "pushed": "true"})
                self.assertEqual(git(remote, "rev-parse", "refs/heads/main"), ack_sha)
                hook = remote / "hooks/pre-receive"
                hook.write_text("#!/bin/sh\nexit 1\n")
                hook.chmod(0o755)
                (writer_checkout / "blocked.txt").write_text("blocked\n")
                git(writer_checkout, "add", "blocked.txt")
                git(writer_checkout, "commit", "-m", "blocked")
                failed_output = Path(directory) / "failed-output"
                rejected = subprocess.run(["bash", "-e", "-c", textwrap.dedent(loop.group())],
                                          cwd=writer_checkout, text=True, capture_output=True,
                                          env={**os.environ, "GITHUB_OUTPUT": str(failed_output)}, timeout=30)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertFalse(failed_output.exists())

    def test_shared_deployment_watch_rejects_missing_target(self):
        source = (ROOT / ".github/workflows/deploy_committed_site.yml").read_text()
        deploy = job(source, "deploy")
        self.assertIn("    concurrency:\n      group: site-watches\n"
                      "      queue: max\n      cancel-in-progress: false\n", deploy)
        self.assertNotIn("group: repository-updates", deploy)
        self.assertIn("timeout-minutes: 90", deploy)
        self.assertIn("ref: ${{ inputs.target_sha }}", deploy)
        self.assertIn("uses: ./.github/actions/deploy-site", deploy)
        guard = deploy.split("      - name: Require the pushed revision\n", 1)[1]
        guard = guard.split("      - name: Checkout the pushed revision\n", 1)[0]
        script = textwrap.dedent(guard.split("        run: |\n", 1)[1])
        for target, valid in (("", False), ("a" * 39, False),
                              ("g" * 40, False), ("a" * 40, True)):
            with self.subTest(target=target):
                result = subprocess.run(["bash", "-e", "-c", script], capture_output=True,
                                        text=True, env={**os.environ, "TARGET_SHA": target}, timeout=10)
                self.assertEqual(result.returncode == 0, valid)
                if not valid:
                    self.assertIn("Missing deployment revision", result.stdout)


if __name__ == "__main__":
    unittest.main()
