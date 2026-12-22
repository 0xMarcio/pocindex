#!/usr/bin/env python3
"""Wait for Pages to publish a revision containing a repository writer's commit."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from email.utils import parsedate_to_datetime
from pathlib import Path


DEPLOY_STEP = "Deploy to GitHub Pages"
GUARD_STEP = "Reject superseded build"
BUILD_GUARD_STEP = "Check publication revision"
ACTIVE = {"requested", "queued", "pending", "waiting", "in_progress"}


def sha(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError("Invalid publication revision")
    return value


def deployment_succeeded(job: dict) -> bool:
    return job.get("name") == "deploy" and job.get("conclusion") == "success" and \
        isinstance(job.get("steps"), list) and any(
            isinstance(step, dict) and step.get("name") == DEPLOY_STEP and
            step.get("conclusion") == "success" for step in job["steps"])


class Budget:
    def __init__(self, seconds=80 * 60, *, clock=time.monotonic, sleep=time.sleep):
        self.clock, self.sleep = clock, sleep
        self.deadline = clock() + seconds

    def remaining(self):
        left = self.deadline - self.clock()
        if left <= 0:
            raise TimeoutError("Pages publication deadline exceeded")
        return left

    def pause(self, seconds):
        if seconds < 0 or seconds >= self.remaining():
            raise TimeoutError("Pages publication deadline cannot accommodate the next wait")
        self.sleep(seconds)
        self.remaining()


class APIError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class GitHub:
    def __init__(self, repository, budget, *, run=subprocess.run, wall_clock=time.time):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise ValueError("Invalid GitHub repository")
        self.repository, self.root = repository, f"repos/{repository}"
        self.budget, self.run, self.wall_clock = budget, run, wall_clock

    def __call__(self, path, method="GET", fields=None):
        args = ["gh", "api", "--include", "--method", method, path]
        if fields is not None:
            args += ["--input", "-"]
        for attempt in range(4):
            status, headers, body, cause = None, {}, "", ""
            try:
                result = self.run(args, input=json.dumps(fields) if fields is not None else None,
                                  text=True, capture_output=True,
                                  timeout=min(30, self.budget.remaining()), check=False)
                head, separator, body = result.stdout.replace("\r\n", "\n").partition("\n\n")
                match = re.match(r"HTTP/\S+ (\d{3})\b", head)
                if match and separator:
                    status = int(match[1])
                    headers = {key.lower(): value.strip() for line in head.splitlines()[1:]
                               if ":" in line for key, value in [line.split(":", 1)]}
                if result.returncode == 0 and status is not None and 200 <= status < 300:
                    self.budget.remaining()
                    return json.loads(body) if body.strip() else None
                cause = " ".join(result.stderr.split())[:300]
                transport = result.returncode == 1 and status is None
            except subprocess.TimeoutExpired:
                transport = True
                cause = "request timed out"
            limited = status == 429 or status == 403 and (
                headers.get("x-ratelimit-remaining") == "0" or "retry-after" in headers or
                "secondary rate limit" in body.lower())
            retryable = transport or limited or status is not None and 500 <= status < 600
            if method != "GET" or not retryable or attempt == 3:
                detail = f"HTTP {status}" if status is not None else "transport or response error"
                raise APIError(f"GitHub {method} {path}: {detail}" + (f"; {cause}" if cause else ""), status)
            delay = 5 * (attempt + 1)
            retry_after = headers.get("retry-after")
            if retry_after is not None:
                try:
                    delay = float(retry_after)
                except ValueError:
                    delay = parsedate_to_datetime(retry_after).timestamp() - self.wall_clock()
            elif limited and headers.get("x-ratelimit-remaining") == "0":
                delay = max(1, float(headers["x-ratelimit-reset"]) - self.wall_clock())
            elif limited:
                delay = 60 * (attempt + 1)
            self.budget.pause(max(0, delay))


def jobs_for(api, budget, run):
    path = f"{api.root}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs"
    for retry in range(3):
        found, expected = [], 0
        for page in range(1, 11):
            payload = api(f"{path}?per_page=100&page={page}")
            if not isinstance(payload, dict) or type(payload.get("total_count")) is not int or \
                    payload["total_count"] < 0 or not isinstance(payload.get("jobs"), list) or \
                    not all(isinstance(job, dict) for job in payload["jobs"]):
                raise ValueError("Invalid Pages job listing")
            expected = max(expected, payload["total_count"])
            batch = payload["jobs"]
            found.extend(batch)
            if len(batch) < 100:
                break
        else:
            raise ValueError("Pages job listing limit reached")
        if len(found) >= expected:
            if any(type(job.get("id")) is not int or job["id"] <= 0 or
                   job.get("run_attempt") != run["run_attempt"] for job in found) or \
                    len({job["id"] for job in found}) != len(found):
                raise ValueError("Invalid Pages job attempt listing")
            return found
        if retry < 2:
            budget.pause(10)
    raise ValueError("Incomplete Pages job listing")


def main_revision(api):
    payload = api(f"{api.root}/git/ref/heads/main")
    if not isinstance(payload, dict) or not isinstance(payload.get("object"), dict):
        raise ValueError("Invalid main reference")
    return sha(payload["object"].get("sha"))


def contains(api, base, candidate):
    sha(base)
    sha(candidate)
    if base != candidate:
        result = api(f"{api.root}/compare/{base}...{candidate}")
        if not isinstance(result, dict) or result.get("status") not in {"ahead", "identical"}:
            raise ValueError(f"Revision {candidate} does not contain {base}")


def validate_run(run, run_id):
    if not isinstance(run, dict) or type(run.get("id")) is not int or run["id"] <= 0 or run["id"] != run_id or \
            run.get("path") != ".github/workflows/site.yml" or run.get("head_branch") != "main" or \
            run.get("event") not in {"push", "schedule", "workflow_dispatch"} or \
            type(run.get("run_attempt")) is not int or run["run_attempt"] < 1:
        raise ValueError("Invalid Pages run identity")
    sha(run.get("head_sha"))
    if run.get("status") not in ACTIVE | {"completed"}:
        raise ValueError("Unknown Pages run status")


def publication_result(run, jobs):
    deploy = next((job for job in jobs if job.get("name") == "deploy"), None)
    if run.get("conclusion") == "success" and deploy and deployment_succeeded(deploy):
        return "published"
    build = next((job for job in jobs if job.get("name") == "build"), {})
    if run.get("conclusion") == "success" and deploy and deploy.get("conclusion") == "skipped" and \
            build.get("conclusion") == "success" and any(
                step.get("name") == BUILD_GUARD_STEP and step.get("conclusion") == "success"
                for step in (build.get("steps") or []) if isinstance(step, dict)):
        return "superseded"
    if run.get("conclusion") == "failure" and deploy and deploy.get("conclusion") == "failure":
        steps = {step.get("name"): step.get("conclusion") for step in (deploy.get("steps") or [])
                 if isinstance(step, dict)}
        # The rejecting step runs only for a validated superseded=true output.
        # Keeping the API read separate makes a read failure distinguishable.
        if steps.get(BUILD_GUARD_STEP) == "success" and steps.get(GUARD_STEP) == "failure" and \
                steps.get(DEPLOY_STEP) == "skipped":
            return "superseded"
    return None


def wait_for_publication(api, budget, run_id, requested, candidate, *, poll_interval=10, dispatched=False):
    lagging, missing, built = 0, 0, None
    while True:
        budget.remaining()
        try:
            run = api(f"{api.root}/actions/runs/{run_id}")
        except APIError as exc:
            # Allow a short visibility delay only for an acknowledged dispatch.
            if not dispatched or built is not None or exc.status != 404 or missing >= 3:
                raise
            missing += 1
            budget.pause(poll_interval)
            continue
        validate_run(run, run_id)
        if dispatched and run["event"] != "workflow_dispatch":
            raise ValueError("Pages dispatch identified a different event")
        if built is None:
            built = run["head_sha"]
            for base in dict.fromkeys((requested, candidate)):
                contains(api, base, built)
        elif built != run["head_sha"]:
            raise ValueError("Pages run revision changed during inspection")
        if run["status"] != "completed":
            budget.pause(poll_interval)
            continue
        attempt = run["run_attempt"]
        jobs = jobs_for(api, budget, run)
        current = api(f"{api.root}/actions/runs/{run_id}")
        validate_run(current, run_id)
        if current["head_sha"] != run["head_sha"] or current["event"] != run["event"]:
            raise ValueError("Pages run identity changed during inspection")
        if current["run_attempt"] != attempt or current["status"] != "completed":
            lagging = 0
            budget.pause(poll_interval)
            continue
        outcome = publication_result(current, jobs)
        if outcome:
            return outcome, current
        lagging += 1
        if lagging >= 3:
            raise RuntimeError(f"Pages run {run_id} ended {current.get('conclusion')}; publication not verified")
        budget.pause(poll_interval)


def publish(api, budget, requested, *, max_builds=4, poll_interval=10):
    requested = sha(requested)
    superseded = 0
    for _ in range(max_builds):
        candidate = main_revision(api)
        contains(api, requested, candidate)
        latest = api(f"{api.root}/actions/workflows/site.yml/runs?branch=main&per_page=1")
        if not isinstance(latest, dict) or not isinstance(latest.get("workflow_runs"), list):
            raise ValueError("Invalid latest Pages run listing")
        runs = latest["workflow_runs"]
        if len(runs) > 1 or any(not isinstance(run, dict) for run in runs):
            raise ValueError("Invalid latest Pages run listing")
        previous = runs[0] if runs else {}
        reuse = previous.get("head_sha") == candidate and previous.get("status") == "completed" and \
            previous.get("conclusion") == "success" and previous.get("event") in {"push", "schedule", "workflow_dispatch"}
        if reuse:
            validate_run(previous, previous.get("id"))
            jobs = jobs_for(api, budget, previous)
            reuse = any(deployment_succeeded(job) for job in jobs)
        if reuse:
            run_id = previous["id"]
        else:
            dispatched = api(f"{api.root}/actions/workflows/site.yml/dispatches", "POST",
                             {"ref": "main", "return_run_details": True})
            run_id = dispatched.get("workflow_run_id") if isinstance(dispatched, dict) else None
            if type(run_id) is not int or run_id <= 0:
                raise ValueError("Pages dispatch returned no exact run ID; not dispatching again")
        print(f"Waiting for Pages run {run_id}: https://github.com/{api.repository}/actions/runs/{run_id}", flush=True)
        outcome, run = wait_for_publication(api, budget, run_id, requested, candidate,
                                            poll_interval=poll_interval, dispatched=not reuse)
        if outcome == "published":
            return {"run_id": run_id, "sha": run["head_sha"], "superseded": superseded}
        current = main_revision(api)
        if current == run["head_sha"]:
            raise ValueError("Pages was skipped without a newer revision")
        contains(api, run["head_sha"], current)
        contains(api, requested, current)
        superseded += 1
        print(f"::notice title=Following newer Pages build::Run {run_id} was superseded by {current}")
    raise RuntimeError(f"Pages publication exceeded {max_builds} builds")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-current", action="store_true")
    args = parser.parse_args(argv)
    try:
        guard = args.check_current
        budget = Budget(180 if guard else 80 * 60)
        api = GitHub(os.environ.get("GITHUB_REPOSITORY", ""), budget)
        if guard:
            target = sha(os.environ.get("GITHUB_SHA"))
            current = main_revision(api)
            stale = current != target
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as handle:
                print(f"superseded={str(stale).lower()}", file=handle)
            if stale:
                print(f"::notice title=Newer Pages build available::Skipping {target}; main is {current}")
            return 0
        target = sha(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, timeout=10).strip())
        result = publish(api, budget, target)
        url = f"https://github.com/{api.repository}"
        summary = (f"Published [{result['sha'][:12]}]({url}/commit/{result['sha']}) containing "
                   f"[{target[:12]}]({url}/commit/{target}) in "
                   f"[Pages run {result['run_id']}]({url}/actions/runs/{result['run_id']}). "
                   f"Superseded builds: {result['superseded']}.")
        print(summary)
        if path := os.environ.get("GITHUB_STEP_SUMMARY"):
            with Path(path).open("a", encoding="utf-8") as handle:
                print(summary, file=handle)
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        print(f"::error title=Pages publication failed::{exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
