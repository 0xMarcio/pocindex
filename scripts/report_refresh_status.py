"""Report every hourly stage and distinguish a commit from a deployed build."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path


STAGES = ("checkout", "python", "pending", "discovery", "readme_discovery",
          "repository_metadata", "trending", "ingest", "refresh", "releases",
          "hero", "counts", "commit")


def status(outcomes: dict[str, str], gap: bool, committed: bool, pushed: bool | None,
           recorded: bool = True, gap_kind: str = "readme", *,
           deployment_deferred: bool = False, cancelled: bool = False) -> tuple[bool, str, str]:
    problems = [f"{name} ({outcomes.get(name) or 'unknown'})" for name in STAGES
                if outcomes.get(name) != "success"]
    if gap:
        kinds = set(gap_kind.split(","))
        if "readme" in kinds:
            problems.append("README coverage gap")
        if "metadata" in kinds:
            problems.append("repository metadata coverage gap")
        if not kinds.intersection({"readme", "metadata"}):
            problems.append("full-refresh coverage gap")
    elif outcomes.get("refresh") == "success" and not recorded:
        problems.append("full-refresh marker was not recorded")
    if committed and pushed is None:
        problems.append("commit push could not be verified")
    elif committed and not pushed:
        problems.append("committed changes were not pushed")
    if pushed and not committed:
        problems.append("push reported without a local commit")
    deployment = outcomes.get("deploy_site") or "unknown"
    if deployment_deferred:
        if cancelled and pushed:
            problems.append("deployment skipped after cancellation")
    else:
        if pushed and deployment != "success":
            problems.append(f"deployment ({deployment})")
        if not pushed and deployment not in ("skipped", ""):
            problems.append(f"unexpected deployment ({deployment})")
    archive = outcomes.get("archive_dispatch") or "unknown"
    if archive != "success":
        problems.append(f"archive dispatch ({archive})")

    if pushed:
        if deployment_deferred:
            publication = ("Changes were pushed; deployment was skipped after cancellation." if cancelled else
                           "Changes were pushed; deployment is pending in a separate job.")
        else:
            publication = "Changes were pushed and deployed." if deployment == "success" else \
                "Changes were pushed; deployment is unverified."
    elif committed and pushed is None:
        publication = "Changes were committed; push is unverified."
    elif committed:
        publication = "Changes were committed locally but not pushed."
    else:
        publication = "No tracked changes were committed."

    full = not any(problem for problem in problems if not problem.startswith("archive dispatch ("))
    if full and archive != "success":
        title = ("Hourly collection complete; archive dispatch failed" if deployment_deferred and pushed else
                 "Full refresh complete; archive dispatch failed")
    elif full and deployment_deferred and pushed:
        title = "Hourly collection complete; deployment pending"
    elif full:
        title = "Complete hourly refresh"
    else:
        title = "Incomplete hourly refresh"
    details = "Problems: " + ", ".join(problems) + "." if problems else "All required stages succeeded."
    return not problems, title, f"{details} {publication}"


def verified_push(target: str) -> bool | None:
    if not re.fullmatch(r"[0-9a-f]{40}", target):
        return None
    try:
        remote = subprocess.run(["git", "ls-remote", "origin", "refs/heads/main"],
                                capture_output=True, text=True, timeout=20, check=True).stdout.split()[0]
        return True if target == remote else None
    except (OSError, subprocess.SubprocessError, IndexError):
        return None


def main() -> int:
    outcomes = dict(part.split("=", 1) for part in os.environ.get("STEP_OUTCOMES", "").split()
                    if "=" in part)
    committed = os.environ.get("COMMITTED") == "true"
    deployment_deferred = os.environ.get("DEPLOYMENT_DEFERRED") == "true"
    cancelled = os.environ.get("CANCELLED") == "true"
    if deployment_deferred:
        acknowledged = os.environ.get("PUSHED") == "true" or (cancelled and
                       os.environ.get("COMMIT_PUSHED") == "true")
        pushed = True if acknowledged else None if committed else False
    else:
        pushed = os.environ.get("PUSHED") == "true"
        if committed and not pushed:
            pushed = verified_push(os.environ.get("PUSH_TARGET", ""))
    clean, title, detail = status(outcomes, os.environ.get("COVERAGE_GAP") == "true",
                                  committed, pushed,
                                  os.environ.get("RECORDED") == "true",
                                  os.environ.get("COVERAGE_KIND", "readme"),
                                  deployment_deferred=deployment_deferred,
                                  cancelled=cancelled)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(path).open("a", encoding="utf-8") as handle:
            print(f"**{title}.** {detail}", file=handle)
    if not clean:
        print(f"::error title={title}::{detail}")
        return 1
    print(f"{title}. {detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
