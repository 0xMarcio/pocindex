#!/usr/bin/env python3
"""Have the site built from main's newest commit, and wait until it is live.

A push by a workflow starts no other workflow, so each job that has pushed a
commit runs this. Site builds run one after the other, take main as it is when
they start, and are all published.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

WAIT = 80 * 60
WORKFLOW = "actions/workflows/site.yml"


def gh(path: str, method: str = "GET", **fields) -> dict:
    """Call the API of this repository."""
    command = ["gh", "api", "--method", method, f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"]
    body = json.dumps(fields) if fields else None
    try:
        return json.loads(subprocess.run(command + (["--input", "-"] if body else []), input=body, text=True,
                                         capture_output=True, timeout=60, check=True).stdout)
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"{method} {path}: {error.stderr.strip()}") from error
    except (subprocess.TimeoutExpired, json.JSONDecodeError) as error:
        raise RuntimeError(f"{method} {path}: {error}") from error


def read(path: str, deadline: float) -> dict:
    """Ask until there is an answer: GitHub may be down, or out of requests for this hour."""
    while True:
        try:
            return gh(path)
        except RuntimeError as error:
            if time.monotonic() > deadline:
                raise
            print(f"Asking again, {error}", flush=True)
            time.sleep(120)


def coming_build(deadline: float) -> dict | None:
    """The newest site run, if it has or will have main as it is now."""
    head = read("git/ref/heads/main", deadline)["object"]["sha"]
    # A pull request from a branch called main is listed here too.
    runs = [run for run in read(f"{WORKFLOW}/runs?branch=main&per_page=10", deadline)["workflow_runs"]
            if run["event"] != "pull_request"]
    if not runs:
        return None
    # A run that waits for its turn is "pending". "queued" it is between two of its jobs too.
    waits = runs[0]["status"] == "pending"
    has_it = runs[0]["head_sha"] == head and runs[0]["conclusion"] in (None, "success")
    return runs[0] if waits or has_it else None


def start_build() -> dict | None:
    try:
        started = gh(f"{WORKFLOW}/dispatches", "POST", ref="main", return_run_details=True)
    except RuntimeError as error:
        print(f"::warning::{error}")
        return None
    return {"id": started["workflow_run_id"], "status": "queued"}


def main() -> int:
    deadline = time.monotonic() + WAIT
    for _ in range(2):
        run = coming_build(deadline) or start_build()
        if run:
            link = f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run['id']}"
            print(f"Waiting for {link}", flush=True)
            while run["status"] != "completed":
                if time.monotonic() > deadline:
                    print(f"::error::Stopped waiting for {link} after {WAIT // 60} minutes in all")
                    return 1
                time.sleep(30)
                run = read(f"actions/runs/{run['id']}", deadline)
            if run["conclusion"] == "success":
                print("The site has it")
                return 0
            print(f"::warning::{link} ended as {run['conclusion']}")
        # A start without an answer may have worked all the same.
        time.sleep(30)
    print("::error::The site was not published in two tries")
    return 1


if __name__ == "__main__":
    sys.exit(main())
