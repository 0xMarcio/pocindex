"""End an hourly run red only when it needs someone.

A step that the next run repeats loses nothing when it fails, so a run without
it ends with a warning. It is an error when any other step did not succeed, or
when no run has been complete for three hours.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

STATE = Path(__file__).resolve().parents[1] / "index" / "github_discovery_state.json"
LIMIT = timedelta(hours=3)
REPEATED = {
    "records": "CVE records",
    "repositories": "GitHub search",
    "readmes": "README search",
    "stars": "stars and dead repositories",
    "lists": "Just landed and Trending",
    "ingest": "new entries from those lists",
    "archive": "the Wayback Machine",
}


def last_complete() -> datetime | None:
    try:
        value = json.loads(STATE.read_text(encoding="utf-8"))["refreshed"]
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (OSError, ValueError, KeyError):
        return None


def status(outcomes: dict[str, str], gaps: list[str], complete: datetime | None,
           now: datetime) -> tuple[str, str]:
    """How an hourly run ends, as error, warning or nothing, and what there is to say."""
    failed = [name for name, outcome in outcomes.items() if outcome != "success"]
    late = [name for name in dict.fromkeys([*failed, *gaps]) if name in REPEATED]
    # A complete update is recorded only when no source is missing.
    missing = set(late) - {"archive"}
    broken = [name for name in failed if name not in REPEATED and not (name == "complete" and missing)]
    late = [REPEATED[name] for name in late]
    if broken:
        return "error", f"Failed: {', '.join([*broken, *late])}"
    if not late:
        return "", "Complete"
    if complete is None or now - complete > LIMIT:
        return "error", f"Nothing complete for more than three hours. Missing now: {', '.join(late)}"
    return "warning", f"The next run makes up for: {', '.join(late)}"


def main() -> int:
    outcomes = dict(part.split("=", 1) for part in os.environ["STEP_OUTCOMES"].split())
    level, text = status(outcomes, os.environ.get("GAPS", "").split(), last_complete(), datetime.now(timezone.utc))
    print(f"::{level}::{text}" if level else text)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as handle:
            print(text, file=handle)
    return int(level == "error")


if __name__ == "__main__":
    sys.exit(main())
