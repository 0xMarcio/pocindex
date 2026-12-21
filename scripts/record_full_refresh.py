"""Advance the full-refresh marker only after contiguous README coverage."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import update_cves
import sync_repo_metadata


def record(now: datetime | None = None, gap_kind: list[str] | None = None) -> bool:
    state = update_cves.load_discovery_state()
    gaps = []
    if not update_cves.readme_coverage_is_contiguous(state):
        gaps.append("readme")
    if sync_repo_metadata.outstanding_repository_metadata():
        gaps.append("metadata")
    if gap_kind is not None:
        gap_kind.extend(gaps)
    if gaps:
        return False
    state["refreshed"] = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    update_cves.write_discovery_state(state)
    return True


def main() -> int:
    gaps: list[str] = []
    complete = record(gap_kind=gaps)
    if not complete:
        detail = "; ".join({"readme": "README discovery still has an unscanned gap",
                            "metadata": "Direct repository link metadata still has unresolved checks"}[kind]
                           for kind in gaps)
        print(f"::notice title=Full refresh incomplete::{detail}")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with Path(output).open("a", encoding="utf-8") as handle:
            print(f"coverage_gap={str(not complete).lower()}", file=handle)
            print(f"coverage_kind={','.join(gaps)}", file=handle)
            print(f"recorded={str(complete).lower()}", file=handle)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
