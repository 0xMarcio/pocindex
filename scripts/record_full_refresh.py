"""Advance the full-refresh marker only after contiguous README coverage."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import update_cves


def record(now: datetime | None = None) -> bool:
    state = update_cves.load_discovery_state()
    if not update_cves.readme_coverage_is_contiguous(state):
        return False
    state["refreshed"] = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    update_cves.write_discovery_state(state)
    return True


def main() -> int:
    complete = record()
    if not complete:
        print("::notice title=Full refresh incomplete::README discovery still has an unscanned gap")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with Path(output).open("a", encoding="utf-8") as handle:
            print(f"coverage_gap={str(not complete).lower()}", file=handle)
            print(f"recorded={str(complete).lower()}", file=handle)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
