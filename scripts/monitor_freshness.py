"""Keep an issue open while the live site has gone three hours without a complete update."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from brand import REPO, SITE, SLUG

FEED = f"{SITE}/trending_poc.json"
STATE = Path(__file__).resolve().parents[1] / "index" / "github_discovery_state.json"
LIMIT = timedelta(hours=3)
BOT = "github-actions[bot]"
MARKER = "<!-- pocindex-freshness-monitor:v1 -->"
WORKFLOW = f"{SLUG}/.github/workflows/monitor_freshness.yml@refs/heads/main"


def refreshed(data: dict) -> datetime:
    return datetime.fromisoformat(data["refreshed"].replace("Z", "+00:00"))


def committed() -> datetime:
    """When the data on main was last complete."""
    return refreshed(json.loads(STATE.read_text(encoding="utf-8")))


def live() -> datetime:
    """When the data on the site was last complete."""
    for attempt in range(3):
        if attempt:
            time.sleep(20)
        try:
            with urllib.request.urlopen(f"{FEED}?{time.time_ns()}", timeout=20) as response:
                return refreshed(json.load(response))
        except (OSError, ValueError, KeyError) as error:
            problem = error
    raise problem


def told(source) -> tuple[datetime | None, str]:
    """A time and how to write it, or none and why."""
    try:
        when = source()
    except (OSError, ValueError, KeyError) as problem:
        return None, f"unknown ({type(problem).__name__}: {problem})"
    return when, f"{when:%Y-%m-%d %H:%M} UTC"


def gh(path: str, method: str = "GET", **fields: str):
    command = ["gh", "api", "--method", method, f"repos/{SLUG}/{path}"]
    for name, value in fields.items():
        command += ["-f", f"{name}={value}"]
    return json.loads(subprocess.run(command, capture_output=True, text=True, timeout=30, check=True).stdout)


def main() -> int:
    if os.environ.get("GITHUB_WORKFLOW_REF") != WORKFLOW:
        print("Only the workflow on main opens and closes the issue")
        return 2
    when, site = told(live)
    late = when is None or datetime.now(timezone.utc) - when > LIMIT
    text = f"Last complete data on the site: {site}\nLast complete data on main: {told(committed)[1]}"
    print(text)

    issues = [issue["number"] for issue in gh(f"issues?state=open&creator={BOT}&per_page=100")
              if MARKER in (issue["body"] or "")]
    if late and not issues:
        gh("issues", "POST", title="The site has had no complete update for three hours",
           body=f"{MARKER}\n{text}\n\nIf both are old, look at [the search]({REPO}/actions/workflows/hot_cves.yml), "
                f"otherwise at [the site's builds]({REPO}/actions/workflows/site.yml).")
    for number in issues if not late else ():
        gh(f"issues/{number}", "PATCH", state="closed")
    return int(late)


if __name__ == "__main__":
    sys.exit(main())
