"""Record that the hourly run has everything, once nothing is left to catch up on."""

from __future__ import annotations

import os
from datetime import datetime, timezone

import sync_repo_metadata
import update_cves


def record(now: datetime) -> list[str]:
    """Set the time of the last complete update, or say what is still open."""
    state = update_cves.load_discovery_state()
    gaps = []
    if not update_cves.readme_coverage_is_contiguous(state):
        gaps.append("readmes")
    if sync_repo_metadata.outstanding_repository_metadata():
        gaps.append("stars")
    if not gaps:
        state["refreshed"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        update_cves.write_discovery_state(state)
    return gaps


if __name__ == "__main__":
    gaps = " ".join(record(datetime.now(timezone.utc)))
    print(f"Still open: {gaps}" if gaps else "Complete")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
        print(f"gaps={gaps}", file=handle)
