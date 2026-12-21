#!/usr/bin/env python3
"""Refresh public repository stars independently of the slower link audit."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from update_cves import GITHUB_GRAPHQL_URL, GitHubClient, http_json, repository_is_nonpublic
import link_health

ROOT = Path(__file__).resolve().parents[1]
METADATA = ROOT / "index" / "repo_meta.json"
STATE = ROOT / ".github" / "repo_metadata_state.json"
BATCH = 50
RETRY_BACKLOG_LIMIT = 200
RETRY_RECOVERY_LIMIT = 20
PUBLIC_CONFIRM_LIMIT = 250
PUBLIC_CONFIRM_WORKERS = 8


def load(path: Path) -> dict:
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(result, dict):
        raise ValueError(f"{path} must contain an object")
    return result


def save(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        json.dump(payload, handle, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        handle.write("\n")
        temporary = Path(handle.name)
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def remember(repositories: list[dict]) -> None:
    """Reuse fresh REST search readings instead of leaving the search cache stale."""
    from build_site import build_cve_list, load_blacklist, repo_from_url, validate_repo_meta
    candidates = {}
    for repo in repositories:
        name = repo_from_url(repo.get("html_url") or "")
        stars = repo.get("stargazers_count")
        if (name and type(stars) is int and stars >= 0 and not repository_is_nonpublic(repo)
                and repo.get("disabled") is not True):
            candidates[name] = repo
    if not candidates:
        return
    entries, _ = build_cve_list(load_blacklist())
    _, archive_ids = archived_repository_requirements(entries)
    readings, conflicts, unknown = {}, set(), set()
    for name, repo in candidates.items():
        if name in archive_ids:
            identifier = repo.get("id", repo.get("databaseId"))
            if type(identifier) is not int or identifier <= 0:
                unknown.add(name)
                continue
            if archive_ids[name] != {str(identifier)}:
                conflicts.add(name)
                continue
        readings[name] = [repo["stargazers_count"], str(repo.get("pushed_at") or "")[:10]]
    stored = validate_repo_meta(load(METADATA))
    for name in conflicts:
        stored.pop(name, None)
    if readings or conflicts:
        stored.update(readings)
        save(METADATA, stored)
    if conflicts or unknown:
        mark_unverified_retries(conflicts | unknown)
    if readings:
        clear_verified_retries(readings)


def survey(names: list[str], client: GitHubClient,
           archive_ids: dict[str, set[str]] | None = None) -> tuple[dict, set[str], set[str], set[str]]:
    """Keep API failures unresolved and reject replacement identities for archives."""
    archive_ids = archive_ids or {}

    def check(batch: list[str]) -> tuple[dict, set[str], set[str], set[str]]:
        aliases = " ".join(
            f"r{i}: repository(owner: {json.dumps(name.split('/', 1)[0])}, "
            f"name: {json.dumps(name.split('/', 1)[1])}) "
            "{ nameWithOwner databaseId isDisabled isPrivate visibility stargazerCount pushedAt }"
            for i, name in enumerate(batch)
        )
        try:
            payload = http_json(GITHUB_GRAPHQL_URL, headers=client.headers,
                                data={"query": "query { " + aliases + " }"})
        except Exception as problem:
            print(f"Repository metadata deferred for {len(batch)} repositories: {problem}")
            return {}, set(), set(batch), set()
        if not isinstance(payload, dict):
            return {}, set(), set(batch), set()
        errors = payload.get("errors") or []
        if any(not problem.get("path") for problem in errors):
            return {}, set(), set(batch), set()
        readings, unavailable, failed, conflicts = {}, set(), set(), set()
        for i, name in enumerate(batch):
            alias = f"r{i}"
            problems = [e for e in errors if e["path"][0] == alias]
            if problems:
                if all(e.get("type") in {"NOT_FOUND", "FORBIDDEN"} and len(e["path"]) == 1
                       for e in problems):
                    unavailable.add(name)
                else:
                    failed.add(name)
                continue
            repo = (payload.get("data") or {}).get(alias)
            if not isinstance(repo, dict):
                failed.add(name)
                continue
            if repository_is_nonpublic(repo) or repo.get("isDisabled") is True:
                unavailable.add(name)
                continue
            if (repo.get("isPrivate") is not False or repo.get("visibility") != "PUBLIC"
                    or repo.get("isDisabled") is not False):
                failed.add(name)
                continue
            if name in archive_ids:
                identifier = repo.get("databaseId")
                if type(identifier) is not int or identifier <= 0:
                    failed.add(name)
                    continue
                if archive_ids[name] != {str(identifier)}:
                    failed.add(name)
                    conflicts.add(name)
                    continue
            stars = repo.get("stargazerCount")
            if type(stars) is not int or stars < 0 or "pushedAt" not in repo:
                failed.add(name)
                continue
            # Preserve the requested key after a rename: existing links still use it.
            readings[name.lower()] = [stars, str(repo.get("pushedAt") or "")[:10]]
        return readings, unavailable, failed, conflicts

    readings, unavailable, failed, conflicts = {}, set(), set(), set()
    batches = [names[i:i + BATCH] for i in range(0, len(names), BATCH)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        for found, absent, errors, replaced in pool.map(check, batches):
            readings.update(found)
            unavailable.update(absent)
            failed.update(errors)
            conflicts.update(replaced)
    return readings, unavailable, failed, conflicts


def archived_repository_requirements(entries: list[dict], ledger: dict | None = None,
                                     records: dict | None = None) -> tuple[set[str], dict[str, set[str]]]:
    from build_site import CURATED, original_artifact, repo_from_url
    from archive_pocs import identity, load_records
    from releases import load_ledger
    from releases import key as release_key

    names = set()
    sources = []
    fields = ["poc", *(field for _, field in CURATED)]
    for entry in entries:
        for field in fields:
            for url in entry.get(field, []):
                original = original_artifact(url)
                if original == url or not (name := repo_from_url(original) or link_health.repository(original)):
                    continue
                names.add(name)
                if entry.get("cve"):
                    sources.append((entry["cve"], original, name))
    if not sources:
        return names, {}
    ledger = load_ledger() if ledger is None else ledger
    release_ids = defaultdict(set)
    for row in ledger.values():
        if row.get("cve") and row.get("url") and row.get("repo"):
            try:
                release_ids[release_key(row["cve"], row["url"])].add(str(row["repo"]))
            except ValueError:
                continue
    records = load_records() if records is None else records
    required_ids = defaultdict(set)
    for cve, original, name in sources:
        try:
            exact = release_ids[release_key(cve, original)]
        except ValueError:
            exact = set()
        record = records.get(identity(original), {})
        if exact:
            required_ids[name].update(exact)
        elif record.get("repo_id"):
            required_ids[name].add(str(record["repo_id"]))
        else:
            parents = list(record.get("parents", {})) or [record.get("parent")]
            for parent in parents:
                if parent:
                    try:
                        required_ids[name].update(release_ids[release_key(cve, parent)])
                    except ValueError:
                        continue
    return names, {name: ids for name, ids in required_ids.items() if ids}


def publication_repositories(entries: list[dict], frontpage: list[dict],
                             *, live_only: bool = False) -> tuple[set[str], set[str]]:
    from build_site import CURATED, original_artifact, repo_from_url

    def published_name(url: str) -> str:
        original = original_artifact(url)
        if live_only and (original != url or link_health.unavailable(url)):
            return ""
        return repo_from_url(original) or (link_health.repository(original) if original != url else "")

    fields = ["poc", *(field for _, field in CURATED)]
    linked = {name for entry in entries for field in fields for url in entry.get(field, [])
              if (name := published_name(url))}
    priority = {name for row in frontpage if (name := published_name(row.get("url") or ""))}
    return linked, priority


def unresolved_published_retries(retries: dict, published: set[str]) -> set[str]:
    confirmed_missing = set(link_health.load()["repositories"])
    return {name for name, row in retries.items() if name in published
            and (row.get("unverified") is not False or name not in confirmed_missing)}


def outstanding_repository_metadata() -> set[str]:
    from build_site import build_cve_list, build_landed, build_trending, load_blacklist

    retries = load(STATE).get("retries", {})
    if not retries:
        return set()
    entries, _ = build_cve_list(load_blacklist())
    stored = load(METADATA)
    frontpage = build_trending(load_blacklist()) + build_landed(entries, stored, {})
    linked, priority = publication_repositories(entries, frontpage, live_only=True)
    return unresolved_published_retries(retries, linked | priority)


def clear_verified_retries(names: Iterable[str]) -> None:
    state = load(STATE)
    retries = dict(state.get("retries", {}))
    for name in names:
        retries.pop(name.lower(), None)
    if retries != state.get("retries", {}):
        save(STATE, {**state, "retries": retries})


def mark_unverified_retries(names: Iterable[str]) -> None:
    state = load(STATE)
    retries = dict(state.get("retries", {}))
    now = datetime.now(timezone.utc)
    for name in names:
        row = retries.get(name, {})
        attempts = row.get("attempts", 0) + 1
        previous_after = row.get("after", "")
        retries[name] = {"attempts": attempts,
                         "after": (previous_after if previous_after > now.isoformat()
                                   else (now + timedelta(hours=min(24, 2 ** min(attempts, 5)))).isoformat()),
                         "unverified": True}
    if retries != state.get("retries", {}):
        save(STATE, {**state, "retries": retries})


def confirmed_missing_row(attempts: int, now: datetime) -> dict:
    return {"attempts": attempts, "after": (now + timedelta(hours=6)).isoformat(),
            "unverified": False}


def mark_confirmed_missing_retries(names: Iterable[str]) -> None:
    state = load(STATE)
    retries = dict(state.get("retries", {}))
    now = datetime.now(timezone.utc)
    for name in names:
        row = retries.get(name, {})
        if row.get("unverified") is not False:
            retries[name] = confirmed_missing_row(row.get("attempts", 1), now)
    if retries != state.get("retries", {}):
        save(STATE, {**state, "retries": retries})


def scope(entries: list[dict], stored: dict, frontpage: list[dict], cursor: str,
          limit: int, deferred: set[str] | None = None,
          retries: set[str] | None = None) -> tuple[list[str], str]:
    linked, priority = publication_repositories(entries, frontpage)
    names = sorted(linked)
    rotating = [name for name in names if name > cursor] + [name for name in names if name <= cursor]
    rotating = rotating[:limit] if limit else rotating
    retry_names = retries or set()
    selected = ((linked - stored.keys() - retry_names) | priority | set(rotating)
                | (set(link_health.load()["repositories"]) - retry_names)) - (deferred or set())
    # A transient failure must not hide a front-page check for up to 24 hours.
    selected |= priority
    return sorted(selected), rotating[-1] if rotating else cursor


def main() -> int:
    from build_site import build_cve_list, build_landed, build_trending, load_blacklist, validate_repo_meta
    from audit_poc_links import is_repository_url, prune_unavailable, slice_after, interleave_by_host
    from build_site import CURATED
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=2000, help="Older repositories per run; 0 refreshes all")
    parser.add_argument("--references", type=int, default=500, help="Older artifact URLs per run; 0 skips them")
    parser.add_argument("--retry-deferred", action="store_true", help="Also recheck repositories in retry cooldown")
    args = parser.parse_args()
    if args.limit < 0 or args.references < 0:
        parser.error("Limits must not be negative")
    entries, _ = build_cve_list(load_blacklist())
    archived_names, archive_ids = archived_repository_requirements(entries)
    stored, state = validate_repo_meta(load(METADATA)), load(STATE)
    frontpage = build_trending(load_blacklist()) + build_landed(entries, stored, {})
    now = datetime.now(timezone.utc)
    retries = state.get("retries", {})
    deferred = {name for name, row in retries.items() if row.get("after", "") > now.isoformat()}
    if args.retry_deferred:
        deferred = set()
    names, cursor = scope(entries, stored, frontpage, state.get("cursor", ""), args.limit,
                          deferred, set(retries))
    linked, priority = publication_repositories(entries, frontpage)
    outstanding_before = unresolved_published_retries(retries, linked | priority)
    suppressed = set(link_health.load()["repositories"])
    due = {name for name, row in retries.items() if name in outstanding_before or name in suppressed
           if (args.retry_deferred or name in outstanding_before and "unverified" not in row
               or row.get("after", "") <= now.isoformat())}
    extra_due = sorted(due - set(names), key=lambda name: (name not in outstanding_before,
                        retries[name].get("after", ""), name))
    # Recheck a small rotating slice of published gaps even during cooldown.
    # Repeated inconclusive responses can eventually defer verification for a day.
    recovery = slice_after(sorted((outstanding_before & deferred) - due - set(names)),
                           state.get("recovery_cursor", ""), RETRY_RECOVERY_LIMIT)
    recovery_cursor = recovery[-1] if recovery else state.get("recovery_cursor", "")
    names = sorted(set(names) | set(extra_due[:RETRY_BACKLOG_LIMIT]) | set(recovery))
    try:
        job_started = int(os.environ["JOB_STARTED"])
    except (KeyError, ValueError):
        job_started = 0
    confirmation_deadline = min(time.time() + 8 * 60,
                                job_started + 45 * 60 if job_started else float("inf"))
    confirmation_remaining = PUBLIC_CONFIRM_LIMIT

    def confirm_public(names_to_check: set[str]) -> tuple[set[str], set[str]]:
        nonlocal confirmation_remaining
        capacity = max(0, int((confirmation_deadline - time.time() - 60)
                              * PUBLIC_CONFIRM_WORKERS // 8))
        selected = sorted(names_to_check,
                          key=lambda name: (name in suppressed, name not in outstanding_before, name))[
            :min(confirmation_remaining, capacity)]
        confirmation_remaining -= len(selected)
        return (link_health.survey_urls([f"https://github.com/{name}" for name in selected],
                                        workers=PUBLIC_CONFIRM_WORKERS, deadline=confirmation_deadline)
                if selected else (set(), set()))

    client = GitHubClient(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "")
    print(f"Checking public availability and metadata for {len(names)} repositories", flush=True)
    readings, unavailable, failed, conflicts = survey(names, client, archive_ids)
    pending_retries = dict(retries)
    attempts = {name: retries.get(name, {}).get("attempts", 0) + 1
                for name in unavailable | failed}
    for name in unavailable | failed:
        hours = min(24, 2 ** min(attempts[name], 5))
        previous_after = retries.get(name, {}).get("after", "")
        after = (previous_after if previous_after > now.isoformat()
                 else (now + timedelta(hours=hours)).isoformat())
        pending_retries[name] = {"attempts": attempts[name],
                                 "after": after,
                                 "unverified": True}
    if unavailable or failed:
        save(STATE, {**state, "retries": pending_retries})
    # An API NOT_FOUND can reflect token permissions. Require the same public
    # GET failure a visitor sees before withdrawing any existing public link.
    confirmed, public_live = confirm_public(unavailable)
    missing = {name for name in unavailable if f"https://github.com/{name}" in confirmed}
    public_live_names = {name for name in unavailable if f"https://github.com/{name}" in public_live
                         and name not in archived_names}
    failed |= unavailable - missing
    unavailable = missing
    if unavailable:
        retained = {name: value for name, value in stored.items() if name.lower() not in unavailable}
        if retained != stored:
            save(METADATA, retained)
    link_health.record(missing=unavailable, healthy=public_live_names)
    reference_cursor = state.get("reference_cursor", "")
    repository_state = {**state, "cursor": cursor, "recovery_cursor": recovery_cursor,
                        "reference_cursor": reference_cursor,
                        "checked": now.isoformat(), "retries": pending_retries}
    save(STATE, repository_state)
    artifact_summary = ""
    if args.references:
        urls = sorted({url for entry in entries for field in ["poc", *(f for _, f in CURATED)]
                       for url in entry.get(field, []) if not is_repository_url(url)
                       and not link_health.unavailable(url)})
        rotating = slice_after(urls, reference_cursor, args.references)
        priority = {row["url"] for row in frontpage if row.get("url")
                    and not is_repository_url(row["url"]) and not link_health.unavailable(row["url"])}
        window = interleave_by_host(sorted(set(rotating) | priority))
        dead, live = link_health.survey_urls(window, workers=16, timeout=5)
        dead_names = {name for url in dead if (name := link_health.repository(url))}
        if dead_names:
            cached = validate_repo_meta(load(METADATA))
            retained = {name: value for name, value in cached.items() if name.lower() not in dead_names}
            if retained != cached:
                save(METADATA, retained)
        link_health.record(dead_urls=dead, live_urls=live)
        reference_cursor = rotating[-1] if rotating else reference_cursor
        artifact_summary = (f"Artifact URLs: {len(window)} checked, {len(dead)} confirmed dead, "
                            f"{len(window) - len(dead) - len(live)} inconclusive")
        print(artifact_summary)
    # Build the post-check scope from the suppressed view before physically
    # withdrawing links. A successful recheck may still restore that source.
    entries, _ = build_cve_list(load_blacklist())
    post_archived, post_ids = archived_repository_requirements(entries)
    post_check = sorted(name for name, ids in post_ids.items() if ids != archive_ids.get(name))
    post_unverified = set()
    post_missing = set()
    if post_check:
        post_readings, post_unavailable, post_failed, post_conflicts = survey(post_check, client, post_ids)
        confirmed, _ = confirm_public(post_unavailable)
        post_missing = {name for name in post_unavailable if f"https://github.com/{name}" in confirmed}
        post_failed |= post_unavailable - post_missing
        post_unverified = post_failed
        rechecked = set(post_check)
        readings = {name: value for name, value in readings.items() if name not in rechecked}
        failed.difference_update(rechecked)
        unavailable.difference_update(rechecked)
        conflicts.difference_update(rechecked)
        readings.update(post_readings)
        failed |= post_failed
        unavailable |= post_missing
        conflicts |= post_conflicts
    public_live_names.difference_update(post_archived)
    newly_required = post_archived - archived_names - set(readings) - unavailable
    newly_unchecked = {name for name in newly_required if name not in pending_retries}
    failed |= newly_unchecked
    post_pending = post_unverified | post_missing | newly_unchecked
    if post_pending:
        for name in post_pending:
            attempt = pending_retries.get(name, {}).get("attempts", 0) + 1
            previous_after = pending_retries.get(name, {}).get("after", "")
            pending_retries[name] = {"attempts": attempt,
                                     "after": (previous_after if previous_after > now.isoformat()
                                               else (now + timedelta(hours=min(24, 2 ** min(attempt, 5)))).isoformat()),
                                     "unverified": True}
        save(STATE, {**repository_state, "reference_cursor": reference_cursor,
                     "retries": pending_retries})
        cached = validate_repo_meta(load(METADATA))
        retained = {name: value for name, value in cached.items() if name.lower() not in post_pending}
        if retained != cached:
            save(METADATA, retained)
    retries = pending_retries
    for name in readings:
        retries.pop(name, None)
    for name in unavailable:
        retries[name] = confirmed_missing_row(retries.get(name, {}).get("attempts", 1), now)
    stored.update(readings)
    for name in conflicts | unavailable | post_unverified | newly_required:
        stored.pop(name, None)
    save(METADATA, stored)
    save(STATE, {**repository_state, "reference_cursor": reference_cursor, "retries": retries})
    link_health.record(missing=post_missing, healthy=readings.keys() | public_live_names)
    prune_unavailable()
    entries, _ = build_cve_list(load_blacklist())
    frontpage = build_trending(load_blacklist()) + build_landed(entries, stored, {})
    linked, priority = publication_repositories(entries, frontpage, live_only=True)
    outstanding = unresolved_published_retries(retries, linked | priority)
    checked = len(set(names) | set(post_check))
    print(f"Repository metadata: {checked} checked, {len(readings)} refreshed, "
          f"{len(unavailable)} unavailable, {len(failed)} newly deferred, "
          f"{len(outstanding)} direct repository link checks outstanding")
    if outstanding:
        print(f"::warning::{len(outstanding)} direct repository link metadata checks remain unresolved; "
              "retries scheduled")
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as handle:
            handle.write(f'### Repository metadata\n\n{checked} checked, {len(readings)} refreshed, '
                         f'{len(unavailable)} confirmed unavailable, '
                         f'{len(failed)} newly deferred, {len(outstanding)} direct repository link checks outstanding.\n')
            if artifact_summary:
                handle.write(f'{artifact_summary}. Unknown links kept.\n')
    return int(bool(outstanding))


if __name__ == "__main__":
    raise SystemExit(main())
