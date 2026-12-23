#!/usr/bin/env python3
"""Rebuild README.md with the most recently updated CVE proof-of-concept repositories."""

from __future__ import annotations

import http.client
import json
import os
import re
import sys
import tempfile
import time
import traceback
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib import error, parse, request

SEARCH_URL = "https://api.github.com/search/repositories"
GRAPHQL_URL = "https://api.github.com/graphql"
PAPERWORK = re.compile(
    r"^(?:readme|licen[cs]e|copying|notice|authors|contributing|code_of_conduct"
    r"|security|changelog|history|\.git|\.editorconfig|\.pre-commit)",
    re.IGNORECASE,
)
PATHS_PER_REPO = 12
YEARS = 5
PER_YEAR = 20
SEARCH_PAGE = 100
SEARCH_LIMIT = 1000
WINDOW_DAYS = 90
MIN_STARS = 2
LANDED_DAYS = 10
LANDED_ROWS = 10
LANDED_BATCH = 20
LANDED_LIMIT = 200
INDEX_HISTORY_LIMIT = 10
LANDED_LANE_MIN = 15
HISTORY_LIMIT = 40
HISTORY_REMAINING = HISTORY_LIMIT
HISTORY_RETRY_HOURS = 4
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
NVD_LOOKUPS = 4
# Reserve time for in-flight requests and atomic writes.
FINISH_SECONDS = 90
HISTORY_SECONDS = 45
# EX_TEMPFAIL: partial results were published.
PARTIAL_EXIT = 75
DEADLINE: float | None = None
INCOMPLETE: list[str] = []
SUMMARY: list[str] = []
USER_AGENT = "0xMarcio-cve-trending"
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from brand import BRAND, DESCRIPTION, SEARCH_GUIDE, SITE, SLUG
from update_cves import (load_blacklist, qualifying_repo_cves, attach_source_artifacts, ensure_cve_entries,
                         repository_is_nonpublic, discovery_search_terms, extract_cves, readme_text,
                         root_has_cve_artifact, is_valid_cve, topic_names, README_FIELDS, README_PATHS,
                         HIDDEN_LIMIT, IncompleteSearch)
import releases
import source_artifacts
from source_artifacts import reviewed_artifacts, reviewed_cves, load_reviews, identity_cves
from sync_repo_metadata import remember as remember_repository_metadata

README = os.path.join(ROOT, "README.md")
TRENDING = os.path.join(ROOT, "index", "trending.json")
GITHUB_INDEX = os.path.join(ROOT, "index", "github.txt")
KEV = os.path.join(ROOT, "index", "kev.json")
STATS = os.path.join(ROOT, "docs", "stats.json")
INK, SOFT, EXPLOITED = "1a1a1a", "575753", "c1230a"   # the site's own colours, for the badges
DESC_LIMIT = 110
FOLDED_AFTER = 2   # years past the newest two are collapsed behind a summary
CVE_ID = re.compile(r"(?<![A-Z0-9])CVE[-_](\d{4})[-_](\d{4,})(?![A-Z0-9])", re.IGNORECASE)
SEARCH_NOT_BEFORE = 0.0
RAW = f"https://raw.githubusercontent.com/{SLUG}/main/docs"
# GitHub's image proxy caches by address: raise this when the artwork is redrawn.
ARTWORK = 2
HERO_URL = f"{RAW}/hero.svg"
SEARCH_CTA_REV = "e7802bd80362260ba630204c8bdab064d3b42c60"
SEARCH_CTA_URL = f"https://raw.githubusercontent.com/{SLUG}/{SEARCH_CTA_REV}/docs/search.svg"
KEV_MARK = f'<img src="{RAW}/kev.svg?v={ARTWORK}" alt="KEV" title="CISA known exploited" height="14">'


class OutOfTime(RuntimeError):
    pass


class SearchSaturated(RuntimeError):
    pass


def time_left() -> float:
    return float("inf") if DEADLINE is None else DEADLINE - time.monotonic()


def pause(seconds: float, what: str) -> None:
    seconds, left = max(0.0, seconds), time_left()
    if left <= seconds:
        raise OutOfTime(f"time budget spent before {what}" if left <= 0 else
                        f"{what} needs a {seconds:.0f}s wait with {left:.0f}s of the budget left")
    time.sleep(seconds)


def note(line: str) -> None:
    print(line)
    SUMMARY.append(line)


def incomplete(lane: str, problem: BaseException | str, kept: str) -> None:
    if isinstance(problem, BaseException):
        if not isinstance(problem, OutOfTime):
            traceback.print_exception(problem)
        problem = f"{type(problem).__name__}: {problem}"
    INCOMPLETE.append(lane)
    note(f"{lane} incomplete: {problem}; {kept}")


class RepositoryObservations:
    """Reconcile IDs, renamed repositories and visibility across observations."""

    def __init__(self) -> None:
        self.rows: dict[tuple[str, int | str], dict] = {}
        self.names: dict[str, tuple[str, int | str]] = {}
        self.public: dict[tuple[str, int | str], bool] = {}
        self.selected: set[tuple[str, int | str]] = set()
        self.order: dict[tuple[str, int | str], int] = {}
        self.sequence = 0

    @staticmethod
    def recency(repo: dict) -> tuple[str, str, str]:
        updated = str(repo.get("updated_at") or "")
        pushed = str(repo.get("pushed_at") or "")
        return max(updated, pushed), pushed, updated

    def add(self, repo: dict, *, selected: bool = False) -> None:
        name = str(repo.get("full_name") or "").lower()
        if not name:
            return
        repo_id = repo.get("id") if type(repo.get("id")) is int and repo["id"] > 0 else None
        if repo_id is not None:
            key = ("id", repo_id)
            placeholder = self.names.get(name)
            placeholder_row = None
            placeholder_public = None
            if placeholder is not None and placeholder[0] == "name":
                placeholder_row = self.rows.pop(placeholder, None)
                placeholder_public = self.public.pop(placeholder, None)
                self.order.pop(placeholder, None)
                if placeholder in self.selected:
                    self.selected.remove(placeholder)
                    selected = True
        else:
            key = self.names.get(name, ("name", name))
            placeholder_row = None
            placeholder_public = None
        previous = self.rows.get(key)
        previous_public = self.public.get(key)
        public = not repository_is_nonpublic(repo)
        row = repo
        for candidate, candidate_public in ((previous, previous_public),
                                            (placeholder_row, placeholder_public)):
            if (candidate is not None and candidate_public == public
                    and str(candidate.get("full_name") or "").lower() == name
                    and self.recency(candidate) >= self.recency(row)):
                row = candidate
        row = dict(row)
        if key[0] == "id":
            row["id"] = key[1]
        self.rows[key] = row
        self.public[key] = public
        if selected:
            self.selected.add(key)
        self.names[name] = key
        self.sequence += 1
        self.order[key] = self.sequence

    def __len__(self) -> int:
        return len(self.rows)

    def covered(self) -> int:
        return len(self.values(current_names=True, public_only=False))

    def values(self, *, current_names: bool = False, public_only: bool = True,
               observed_order: bool = False, limit: int | None = None,
               selected_only: bool = False) -> list[dict]:
        keys = (dict.fromkeys(key for name, key in self.names.items()
                              if str(self.rows[key].get("full_name") or "").lower() == name)
                if current_names else self.rows.keys())
        if selected_only:
            keys = [key for key in keys if key in self.selected]
        public = [key for key in keys if self.public[key]]
        public.sort(key=lambda key: self.recency(self.rows[key]), reverse=True)
        selected = public if limit is None else public[:limit]
        if not public_only:
            selected += [key for key in keys if not self.public[key]]
        if observed_order:
            selected.sort(key=lambda key: self.order[key])
        return [self.rows[key] for key in selected]


def search(query: str, *, limit: int = SEARCH_LIMIT,
           most: int | None = None,
           include_nonpublic: bool = False,
           observer: Callable[[dict], None] | None = None) -> tuple[int, list[dict]]:
    """Read up to limit distinct repositories, and make sure that none is missing.

    A push while the pages are read moves repositories between them, so a search
    that came back short is read again, up to three times in all. Places that two
    readings in a row found empty are not missing: GitHub counts a few
    repositories that it never shows. SearchSaturated if there are more than most.

    Normal results contain public rows in recency order. With include_nonpublic,
    public and private rows are in observation order, and only public rows count
    toward the limit. observer receives every row as it was read.
    """
    if "is:public" not in query.split():
        query += " is:public"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT}
    # The token authenticates the API only; it is never placed in the URL,
    # written to disk, or printed, so it cannot leak through logs or the commit.
    token = github_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    found = RepositoryObservations()
    total = 0
    hidden = None
    global SEARCH_NOT_BEFORE
    limit = min(limit, SEARCH_LIMIT)
    for _ in range(3):
        pass_found = RepositoryObservations()
        empty = 0
        for page in range(1, (limit + SEARCH_PAGE - 1) // SEARCH_PAGE + 1):
            # The REST API reads sort and order. The website's s and o are ignored
            # and leave the results in best-match order.
            url = SEARCH_URL + "?" + parse.urlencode({
                "q": query,
                "sort": "updated",
                "order": "desc",
                "per_page": SEARCH_PAGE,
                "page": page,
            })
            for attempt in range(3):
                delay = 5 * (attempt + 1)
                pause(SEARCH_NOT_BEFORE - time.monotonic(), "a GitHub search")
                SEARCH_NOT_BEFORE = time.monotonic() + (2.1 if token else 6.1)
                try:
                    with request.urlopen(request.Request(url, headers=headers), timeout=30) as response:
                        payload = json.load(response)
                except error.HTTPError as problem:
                    if problem.code not in {403, 429, 500, 502, 503, 504} or attempt == 2:
                        raise
                    if problem.code in {403, 429}:
                        limits = problem.headers or {}
                        try:
                            if limits.get("Retry-After"):
                                delay = max(delay, float(limits["Retry-After"]))
                            elif str(limits.get("X-RateLimit-Remaining")) == "0" and limits.get("X-RateLimit-Reset"):
                                delay = max(delay, float(limits["X-RateLimit-Reset"]) - time.time() + 1)
                            else:
                                delay = max(delay, 60 * 2 ** attempt)
                        except (TypeError, ValueError):
                            delay = max(delay, 60)
                except (error.URLError, TimeoutError, json.JSONDecodeError,
                        http.client.IncompleteRead, ConnectionResetError):
                    if attempt == 2:
                        raise
                else:
                    if (not isinstance(payload, dict) or type(payload.get("total_count")) is not int
                            or payload["total_count"] < 0 or not isinstance(payload.get("items"), list)):
                        raise RuntimeError(f"GitHub search returned malformed results for {query}")
                    if most is not None and payload["total_count"] > most:
                        raise SearchSaturated(f"GitHub has {payload['total_count']} repositories for {query}")
                    # A search that runs out of time still answers, with whatever
                    # it had found so far.
                    if not payload.get("incomplete_results"):
                        break
                    if attempt == 2:
                        raise RuntimeError(f"GitHub returned incomplete results for {query}")
                pause(delay, "a GitHub search retry")
            total = max(total, payload["total_count"])
            items = payload["items"]
            empty += max(0, min(SEARCH_PAGE, payload["total_count"] - (page - 1) * SEARCH_PAGE) - len(items))
            for repo in items:
                if observer is not None:
                    observer(repo)
                pass_found.add(repo)
                found.add(repo)
            if pass_found.covered() >= min(total, limit) or not items:
                break
        missing = min(total, limit) - found.covered()
        if missing <= 0:
            break
        if missing == empty == hidden and empty <= HIDDEN_LIMIT:
            print(f"GitHub counts {hidden} more than it shows for {query}")
            break
        hidden = empty
    else:
        raise IncompleteSearch(f"GitHub search returned only {found.covered()} of {min(total, limit)} repositories for {query}",
                               total)
    return total, found.values(current_names=True, public_only=not include_nonpublic,
                               observed_order=include_nonpublic, limit=limit)


def nvd_description(cve: str) -> str:
    """The CVE's own summary, for a repository that shipped without one.

    A row reading only "CVE-2026-40179" tells nobody what landed. The index
    already holds the NVD text for that id, so it stands in.
    """
    if not cve:
        return ""
    path = os.path.join(ROOT, "cves", cve.split("-")[1], f"{cve}.md")
    try:
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
    except OSError:
        return ""
    start = body.find("### Description")
    if start < 0:
        return ""
    block = body[start + len("### Description"):]
    end = block.find("\n###")
    text = block[:end if end > 0 else len(block)]
    return " ".join(text.split())


def nvd_lookup(cve: str) -> str:
    """Ask NVD directly for a CVE the index has not caught up with yet.

    The newest exploits are for the newest CVEs, which is exactly when the
    daily sync has not run and the local summary does not exist.
    """
    url = NVD_API + parse.quote(cve)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    try:
        with request.urlopen(request.Request(url, headers=headers), timeout=20) as response:
            payload = json.load(response)
        for item in payload.get("vulnerabilities") or []:
            for entry in item.get("cve", {}).get("descriptions") or []:
                if entry.get("lang") == "en" and entry.get("value"):
                    return " ".join(str(entry["value"]).split())
    except Exception as problem:
        print(f"NVD lookup for {cve} failed: {problem}")
    return ""


def published_repositories(repositories: list[dict]) -> list[dict]:
    from build_site import load_metadata
    metadata = load_metadata()
    repositories = [repo for repo in repositories if not (metadata.get(cve_of(repo)) or {}).get("rejected")]
    _, unavailable = ensure_cve_entries({cve_of(repo) for repo in repositories if cve_of(repo)}, dry_run=False)
    return [repo for repo in repositories if cve_of(repo) not in unavailable]


def release_dates(repositories: list[dict], token: str, paths: dict[str, list[str]],
                  ledger: dict) -> None:
    """Resolve first qualifying content once, retaining the evidence across runs."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    global HISTORY_REMAINING
    now = releases.utcnow()
    queued, reused = [], []

    def repository_evidence(repo):
        return {name: value for name, value in {
            "repo": repo.get("id"), "created": repo.get("created_at"),
            "pushed_at": repo.get("pushed_at"), "head": repo.get("revision"),
        }.items() if value is not None}

    def deferred_evidence(repo, url):
        evidence = {"error": "History inspection deferred", "deferred": True}
        selected = paths.get((repo["full_name"], cve_of(repo), url), [])
        if url != repo["html_url"] and artifact_file_url(url) and len(selected) == 1:
            evidence["artifact_path"] = selected[0]
        return evidence

    for repo in repositories:
        cve = cve_of(repo)
        url = repo.get("_artifact_url") or repo["html_url"]
        old = ledger.get(releases.key(cve, url), {})
        scoped = paths.get((repo["full_name"], cve, url), []) if url != repo["html_url"] else None
        exact_file = url != repo["html_url"] and artifact_file_url(url)
        same_artifact = (scoped is None or not exact_file
                         or len(scoped) == 1 and (not old.get("paths") or old.get("paths") == scoped))
        replaced = releases.repository_replaced(old, repo.get("id"))
        checked = releases.timestamp(old.get("checked"))
        dated = (not replaced and same_artifact and old.get("commit_verified") and old.get("released")
                 and (old.get("history_version") or 0) >= releases.HISTORY_VERSION)
        cooling = (not replaced and same_artifact and not dated and HISTORY_RETRY_HOURS > 0
                   and old.get("head") == repo.get("revision")
                   and checked and datetime.now(timezone.utc) - checked < timedelta(hours=HISTORY_RETRY_HOURS))
        if dated or cooling:
            reused.append((repo, url, None))
        elif HISTORY_REMAINING <= 0:
            reused.append((repo, url, deferred_evidence(repo, url)))
        else:
            HISTORY_REMAINING -= 1
            queued.append((repo, url))

    def inspect(candidate):
        repo, url = candidate
        if time_left() < HISTORY_SECONDS:
            return repo, url, deferred_evidence(repo, url)
        cve = cve_of(repo)
        history = None
        if repo.get("_pinned_file"):
            path = None
            try:
                history = releases.GitHubHistory(headers)
                history.begin(budget_seconds=HISTORY_SECONDS)
                path = paths[(repo["full_name"], cve, url)][0]
                entries = history.qualifying(repo["full_name"], repo["revision"], [path], cve)
                attributed = False
                for entry in entries:
                    reviewed = source_artifacts.reviewed_blob_identity(
                        repo["full_name"], entry["path"], revision=repo["revision"], cves={cve},
                        oid=entry.get("sha"), size=entry.get("size"), include_companions=False,
                        reviews=history.reviews)
                    if reviewed:
                        attributed = True
                        break
                    source = history.blob(repo["full_name"], entry)
                    mentioned = source_artifacts.identity_cves(source.decode("utf-8", "replace"))
                    approved = source_artifacts.approved_cves_for_artifact(
                        repo["full_name"], entry["path"], source, reviews=history.reviews)
                    if cve in approved or ((not mentioned or cve in mentioned) and cve in (
                            mentioned | source_artifacts.identity_cves(entry["path"]))):
                        attributed = True
                        break
                if not attributed:
                    return repo, url, {"artifact_path": path,
                                       "error": "Pinned source has no qualifying artifact for the indexed CVE"}
            except Exception as problem:
                result = {"error": str(problem)}
                if path is not None:
                    result["artifact_path"] = path
                if isinstance(problem, releases.HistoryDeferred):
                    result.update(repository_evidence(repo), deferred=True, checked=now)
                elif releases.transient_history_error(problem):
                    result["transient"] = True
                return repo, url, result
        artifact = url != repo["html_url"]
        exact_file = artifact and artifact_file_url(url)
        selected_paths = (paths.get((repo["full_name"], cve, url), []) if artifact else
                          paths.get((repo["full_name"], cve), paths.get(repo["full_name"], [])))
        evidence = releases.current_repository_evidence(
            repo, selected_paths, headers, cve=cve, history=history,
            artifact_path=selected_paths[0] if exact_file and len(selected_paths) == 1 else None,
            max_requests=40, prior=ledger.get(releases.key(cve_of(repo), artifact_link(repo)[0])),
        )
        return repo, url, evidence

    with ThreadPoolExecutor(max_workers=4) as pool:
        inspected = list(pool.map(inspect, queued)) + reused
    for repo, url, evidence in inspected:
        identity = releases.key(cve_of(repo), url)
        transient = bool(evidence and evidence.get("transient"))
        if transient:
            lane = f"CVE-{cve_of(repo).split('-')[1]} release history"
            if lane not in INCOMPLETE:
                incomplete(lane, evidence.get("error", "GitHub history unavailable"),
                           "kept prior dates and left unverified sources pending")
            evidence = {name: value for name, value in evidence.items() if name != "checked"}
        if evidence is not None and (not evidence.get("deferred") or
                                     releases.repository_replaced(ledger.get(identity, {}), repo.get("id"))):
            evidence = {**repository_evidence(repo), **evidence}
        row = releases.record(ledger, cve_of(repo), url, evidence)
        if transient:
            row.pop("checked", None)
        elif evidence is not None and not evidence.get("deferred"):
            row.update(checked=now, head=repo.get("revision"))
    releases.resolve_copies(ledger)
    releases.mark_bulk(ledger)
    for repo, url, _ in inspected:
        row = ledger[releases.key(cve_of(repo), url)]
        repo.update(_released=row.get("released"), _basis=row.get("basis"),
                    _copy=bool(row.get("copy")), _bulk=bool(row.get("bulk")))


def search_window(query: str, start: date, end: date, *,
                  include_nonpublic: bool = False,
                  observer: Callable[[dict], None] | None = None) -> tuple[int, list[dict]]:
    """Read every repository pushed from start to end, both days included.

    GitHub shows the first thousand of a search, so each day is a search of its
    own, and one with more is halved until its parts fit, down to a minute.

    A repository that is pushed again leaves a past day, and the count can then
    promise one that no page shows. Such a day is halved until its parts fit on
    one page, which cannot change while it is read. Less than a minute is read
    over as many pages as it needs.
    """
    marker = f"pushed:>={start.isoformat()}"
    if start > end or marker not in query.split():
        raise ValueError("a search by window needs the pushed date it starts from")
    found = RepositoryObservations()

    def observe(repo: dict) -> None:
        found.add(repo)
        if observer is not None:
            observer(repo)

    total = 0
    midnight = datetime.combine(start, datetime.min.time(), tzinfo=timezone.utc)
    windows = [(midnight + timedelta(days=day), midnight + timedelta(days=day + 1, seconds=-1), SEARCH_LIMIT)
               for day in range((end - start).days + 1)]
    while windows:
        low, high, most = windows.pop(0)
        window = f"pushed:{low:%Y-%m-%dT%H:%M:%SZ}..{high:%Y-%m-%dT%H:%M:%SZ}"
        half = (high - low).seconds // 2
        try:
            total += search(query.replace(marker, window, 1), most=most if half >= 30 else SEARCH_LIMIT, observer=observe)[0]
        except (SearchSaturated, IncompleteSearch) as problem:
            incomplete = isinstance(problem, IncompleteSearch)
            if half < 30 or incomplete and problem.count <= SEARCH_PAGE:
                raise
            if incomplete:
                most = SEARCH_PAGE
            windows[:0] = [(low, low + timedelta(seconds=half), most), (low + timedelta(seconds=half + 1), high, most)]
    return total, found.values(current_names=True, public_only=not include_nonpublic,
                               observed_order=include_nonpublic)


def search_candidates(identifier: str, filters: str, *,
                      failures: list[str] | None = None,
                      window: tuple[date, date] | None = None) -> tuple[int, list[dict]]:
    """Collect candidates; optionally retain successful queries after a failure."""
    found = RepositoryObservations()
    queries = discovery_search_terms(identifier)
    aliases = {row["repository"] for row in load_reviews()
               if row["cve"].startswith(identifier + "-") and not identity_cves(row["repository"])}
    for name in sorted(aliases):
        owner, repository = name.split("/", 1)
        queries.append(f'"{repository}" in:name user:{owner}')
    for position, terms in enumerate(queries):
        query = f"{terms} {filters} fork:false"
        # The landed README lane can judge at most this many recent rows.
        # Keep the full search window for per-year trending candidates.
        try:
            if position == 0 and window is not None:
                _, rows = search_window(query, *window, include_nonpublic=True, observer=found.add)
            else:
                _, rows = (search(query, limit=LANDED_LIMIT, include_nonpublic=True,
                                  observer=found.add)
                           if identifier == "CVE" and "in:readme" in terms else
                           search(query, include_nonpublic=True, observer=found.add))
        except OutOfTime:
            raise
        except Exception as problem:
            if failures is None:
                raise
            traceback.print_exception(problem)
            failures.append(f"{terms}: {type(problem).__name__}: {problem}")
            continue
        print(f"Discovery {terms}: {sum(not repository_is_nonpublic(repo) for repo in rows)} candidates")
        for repo in rows:
            found.add(repo, selected=True)
    results = found.values(current_names=True, selected_only=True)
    return len(results), results


def unverified_index_candidates(ledger: dict, *, limit: int = INDEX_HISTORY_LIMIT) -> list[dict]:
    """Retry indexed PoCs without release proof, including old-push creations."""
    import link_health
    from build_site import load_metadata

    new, pending = [], []
    metadata = load_metadata()
    with open(GITHUB_INDEX, encoding="utf-8") as handle:
        for line in handle:
            cve, separator, url = line.rstrip("\n").partition(" - ")
            if (not separator or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve)
                    or (metadata.get(cve) or {}).get("rejected")):
                continue
            name = link_health.repository(url)
            if not name:
                continue
            row = ledger.get(releases.key(cve, url))
            if row and (row.get("released") or row.get("gone") or row.get("copy") or row.get("bulk")
                        or row.get("imported") or not row.get("seen")):
                continue
            checked = (max((moment for field in ("checked", "gate_checked")
                            if (moment := releases.timestamp(row.get(field)))), default=None)
                       if row else None)
            if checked and (
                datetime.now(timezone.utc) - checked < timedelta(hours=HISTORY_RETRY_HOURS)
            ):
                continue
            candidate = {"cve": cve, "_cve": cve, "_index_pending": True,
                         "full_name": name, "name": name.split("/", 1)[1],
                         "html_url": f"https://github.com/{name}", "_requested_url": url}
            if row:
                pending.append((row["seen"], checked.isoformat() if checked else row["seen"], candidate))
            else:
                new.append(candidate)
    new.sort(key=lambda item: tuple(map(int, item["cve"].split("-")[1:])), reverse=True)
    recent = [item[2] for item in sorted(pending, key=lambda item: item[0], reverse=True)]
    oldest = [item[2] for item in sorted(pending, key=lambda item: item[1])]
    selected = new[:limit if not pending else (limit * 7 + 9) // 10]
    chosen = {(row["cve"], row["_requested_url"]) for row in selected}
    remaining = limit - len(selected)
    for group in (recent[:remaining * 7 // 10], oldest, recent, new):
        for row in group:
            key = row["cve"], row["_requested_url"]
            if len(selected) == limit:
                return selected
            if key not in chosen:
                selected.append(row)
                chosen.add(key)
    return selected


def indexed_artifact_path(url: str, default_branch: str) -> tuple[str, str | None] | None:
    """Resolve an indexed source URL to its exact history scope."""
    try:
        parsed = parse.urlsplit(url)
    except ValueError:
        return None
    parts = [parse.unquote(part) for part in parsed.path.strip("/").split("/")]
    host = (parsed.hostname or "").lower()
    if host in {"github.com", "www.github.com"}:
        if len(parts) == 2:
            return "", None
        if (len(parts) < 4 or parts[2] not in {"blob", "tree", "raw"}
                or parts[2] in {"blob", "raw"} and len(parts) < 5):
            return None
        kind = parts[2]
        tail = "/".join(parts[3:])
    elif host == "raw.githubusercontent.com" and len(parts) >= 4:
        kind = "raw"
        tail = "/".join(parts[2:])
    else:
        return None
    head, _, remainder = tail.partition("/")
    if source_artifacts.valid_revision(head):
        path, revision = remainder, head
    elif default_branch and tail.startswith(default_branch + "/"):
        path, revision = tail[len(default_branch) + 1:], None
    else:
        return None
    if not path:
        return ("", revision) if kind == "tree" and revision else None
    return (path, revision) if source_artifacts.valid_path(path) else None


def artifact_file_url(url: str) -> bool:
    """Whether a source URL identifies one file rather than a directory."""
    try:
        parsed = parse.urlsplit(url)
    except ValueError:
        return False
    parts = parsed.path.strip("/").split("/")
    host = (parsed.hostname or "").lower()
    return bool(
        host == "raw.githubusercontent.com" and len(parts) >= 4
        or host in {"github.com", "www.github.com"} and len(parts) >= 5 and parts[2] in {"blob", "raw"}
    )


def just_landed(token: str, ledger: dict | None = None, *, index_pending: list[dict] | None = None) -> list[dict]:
    """First qualifying artifact releases, independently of stars or Trending."""
    ledger = releases.load_ledger() if ledger is None else ledger
    started = time.monotonic()
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=LANDED_DAYS)
    since = cutoff.date()
    failures: list[str] = []
    try:
        _, rows = search_candidates("CVE", f"pushed:>={since}", failures=failures,
                                    window=(since, now.date()))
    except OutOfTime as problem:
        incomplete("just landed", problem, "listed from the release ledger alone")
        return []
    if failures:
        incomplete("just landed", "; ".join(failures), "judged the other searches' candidates")
    candidates, seen = [], set()
    for repo in rows:
        name = str(repo.get("full_name") or "")
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        candidates.append(repo)
    candidates.sort(key=lambda repo: str(repo.get("pushed_at") or ""), reverse=True)
    # README matches include many general repositories. Give that lane its
    # own budget so it cannot displace the name/description candidates.
    pending = (index_pending or [])[:INDEX_HISTORY_LIMIT]
    pending_names = {(repo["full_name"].lower(), repo["_cve"]) for repo in pending}
    named = [repo for repo in candidates if cve_of(repo) and
             (repo["full_name"].lower(), cve_of(repo)) not in pending_names][:LANDED_LIMIT]
    readme = [repo for repo in candidates if not cve_of(repo)][:LANDED_LIMIT]
    reserved = named[:LANDED_LANE_MIN] + readme[:LANDED_LANE_MIN]
    tail = named[LANDED_LANE_MIN:] + readme[LANDED_LANE_MIN:]
    tail.sort(key=lambda repo: str(repo.get("pushed_at") or ""), reverse=True)
    pool = pending + reserved + tail
    reserved_count = len(pending) + len(reserved)
    # Imported history can put a repository's creation after its last push.
    # Old release evidence may be later still. Bound every uninspected suffix
    # before deciding that its rows cannot enter the ten newest releases.
    import link_health
    names = {repo["full_name"].lower() for repo in pool}
    historical: dict[str, datetime] = {}
    for row in ledger.values():
        name = link_health.repository(str(row.get("url") or ""))
        if name not in names:
            continue
        for field in ("released", "created", "public", "commit", "merged", "source"):
            moment = releases.timestamp(row.get(field))
            if moment and (name not in historical or moment > historical[name]):
                historical[name] = moment
        if row.get("absence_verified"):
            moment = releases.timestamp(row.get("seen"))
            if moment and (name not in historical or moment > historical[name]):
                historical[name] = moment
    suffix_latest = []
    for repo in pool:
        created = releases.timestamp(repo.get("created_at"))
        pushed = releases.timestamp(repo.get("pushed_at"))
        if created is None or pushed is None:
            suffix_latest.append(now)
        else:
            suffix_latest.append(max(created, pushed, historical.get(repo["full_name"].lower(), created)))
    for index in range(len(suffix_latest) - 2, -1, -1):
        suffix_latest[index] = max(suffix_latest[index], suffix_latest[index + 1])
    fresh: list[dict] = []
    judged = rejected = undated = 0
    for start in range(0, len(pool), LANDED_BATCH):
        if (len(fresh) >= LANDED_ROWS and start >= reserved_count
                and suffix_latest[start] <= releases.timestamp(fresh[LANDED_ROWS - 1]["_released"])):
            break
        batch = pool[start:start + LANDED_BATCH]
        try:
            accepted, paths = qualifying_repositories(batch, token)
            accepted = published_repositories(accepted)
            release_dates(accepted, token, paths, ledger)
        except Exception as problem:
            incomplete("just landed", problem, f"kept {len(fresh)} rows from {judged} judged candidates")
            break
        accepted_pairs = {(cve_of(repo), repo.get("_artifact_url") or repo["html_url"])
                          for repo in accepted}
        for repo in batch:
            if not repo.get("_index_pending") or (repo["_cve"], repo["_requested_url"]) in accepted_pairs:
                continue
            row = releases.record(ledger, repo["_cve"], repo["_requested_url"])
            row["gate_checked"] = releases.utcnow()
        judged += len(batch)
        rejected += len(batch) - len(accepted)
        for repo in accepted:
            released = releases.timestamp(repo.get("_released"))
            if released is None:
                undated += 1
            elif cutoff <= released <= datetime.now(timezone.utc) and not repo.get("_copy") and not repo.get("_bulk"):
                fresh.append(repo)
        fresh.sort(key=lambda repo: repo["_released"], reverse=True)
    note(f"just landed: {judged} of {len(candidates) + len(pending)} candidates judged, "
         f"{len(fresh)} qualified, {rejected} rejected, {undated} awaiting release evidence "
         f"in {time.monotonic() - started:.0f}s")
    return fresh[:LANDED_ROWS]


def ledger_landed(ledger: dict, candidates: list[dict]) -> list[dict]:
    import link_health
    from build_site import build_cve_list, build_landed, dedupe_source_links, source_key, CURATED, REPO_META
    entries, _ = build_cve_list(load_blacklist())
    published = {entry["cve"]: entry for entry in entries}
    metadata = json.loads(REPO_META.read_text(encoding="utf-8"))
    rows = {}
    for item in build_landed(entries, metadata, known_exploited(), ledger):
        rows[releases.key(item["cve"], item["url"])] = {
            "cve": item["cve"], "name": item["name"], "html_url": item["url"],
            "description": item["desc"], "stargazers_count": item["stars"],
            "_released": item["released"], "_basis": item["basis"],
        }
    for repo in candidates:
        cve = cve_of(repo)
        url = repo.get("_artifact_url") or repo["html_url"]
        if link_health.unavailable(url):
            continue
        entry = published.get(cve, {})
        curated = [link for _, field in CURATED for link in entry.get(field, [])
                   if source_key(link) == source_key(url)]
        if curated and releases.key(cve, url) not in {releases.key(cve, link) for link in curated}:
            continue
        siblings = [link for link in entry.get("poc", []) if source_key(link) == source_key(url)]
        identity = releases.key(cve, url)
        retained = {releases.key(cve, link) for link in dedupe_source_links([*siblings, url], cve)}
        if identity not in retained:
            continue
        current = ledger.get(identity, {})
        if any(current.get(flag) for flag in ("copy", "gone", "bulk")):
            continue
        if not curated:
            rows = {other: item for other, item in rows.items()
                    if other in retained or cve_of(item) != cve
                    or source_key(item.get("_artifact_url") or item["html_url"]) != source_key(url)}
        rows[identity] = repo
    return sorted(rows.values(), key=lambda repo: repo["_released"], reverse=True)[:LANDED_ROWS]


def star_cell(value: int | None) -> str:
    return f"{value}\u2b50" if value is not None else "N/A"


def artifact_link(repo: dict) -> tuple[str, bool]:
    url = repo.get("_artifact_url") or repo.get("html_url") or ""
    parsed = parse.urlsplit(url)
    artifact = parsed.hostname != "github.com" or len(parsed.path.strip("/").split("/")) != 2
    return url, artifact


def search_year(year: int, since: str) -> tuple[int, list[dict]]:
    """Return how many PoC repositories for one CVE year were pushed since a
    date, and every result GitHub exposes for the final artifact-date sort.
    """
    total, rows = search_candidates(f"CVE-{year}", f"stars:>{MIN_STARS} pushed:>{since}")
    for row in rows:
        row["_year"] = year
    return total, rows


def github_token() -> str:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""


def graphql(query: str, token: str) -> dict:
    body = json.dumps({"query": query}).encode("utf-8")
    aliases = set(re.findall(r"\b(r\d+)\s*:\s*repository\s*\(", query))
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    for attempt in range(3):
        pause(0, "a GitHub GraphQL query")
        try:
            with request.urlopen(
                request.Request(GRAPHQL_URL, data=body, headers=headers, method="POST"),
                timeout=45,
            ) as response:
                payload = json.load(response)
        except error.HTTPError as exc:
            if exc.code not in {403, 429, 500, 502, 503, 504} or attempt == 2:
                raise
        except (error.URLError, TimeoutError, json.JSONDecodeError,
                http.client.IncompleteRead, ConnectionResetError):
            if attempt == 2:
                raise
        else:
            data = payload.get("data") or {}
            errors = payload.get("errors") or []
            # Only a confirmed missing repository is safe to skip. Nested
            # lookup failures and partial responses must not remove good rows.
            failed = []
            for item in errors:
                path = item.get("path") or []
                if not (
                    item.get("type") == "NOT_FOUND" and len(path) == 1
                    and path[0] in aliases and path[0] in data and data[path[0]] is None
                ):
                    failed.append(item)
            if not failed and aliases.issubset(data):
                return data
            if attempt == 2:
                reason = (failed[0].get("message") or failed[0]) if failed else "missing repository data"
                raise RuntimeError(f"GitHub GraphQL failed: {reason}")
        pause(4 * (attempt + 1), "a GitHub GraphQL retry")
    return {}


def repository_alias(index: int, full_name: str, body: str) -> str:
    owner, name = full_name.split("/", 1)
    return (
        f"r{index}: repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) "
        f"{{ {body} }}"
    )


def code_paths(full_names: list[str], token: str) -> dict[str, list[str]]:
    """Root entries of each repository that are not paperwork."""
    paths: dict[str, list[str]] = {}
    for start in range(0, len(full_names), 20):
        batch = full_names[start : start + 20]
        query = "query { " + " ".join(
            repository_alias(i, n, 'object(expression: "HEAD:") { ... on Tree { entries { name } } }')
            for i, n in enumerate(batch)
        ) + " }"
        data = graphql(query, token)
        for index, full_name in enumerate(batch):
            tree = ((data.get(f"r{index}") or {}).get("object") or {}).get("entries") or []
            names = [str(e.get("name") or "") for e in tree]
            paths[full_name] = [n for n in names if n and not PAPERWORK.match(n)][:PATHS_PER_REPO]
    return paths


def qualifying_repositories(
    repositories: list[dict], token: str
) -> tuple[list[dict], dict[str, list[str]]]:
    """Apply the index's PoC classifier before publishing a trending row."""
    accepted: list[dict] = []
    code: dict[str, list[str]] = {}
    blacklist = load_blacklist()
    fields = """
      databaseId description stargazerCount isFork createdAt pushedAt isPrivate visibility
      defaultBranchRef { name target { oid } }
    """ + README_FIELDS + """
      root: object(expression: \"HEAD:\") {
        ... on Tree { entries { name type oid } }
      }
    """
    batches = [repositories[start:start + 20] for start in range(0, len(repositories), 20)]

    def describe(batch: list[dict]) -> dict:
        query = "query { " + " ".join(
            repository_alias(i, str(repo.get("full_name") or ""), fields)
            for i, repo in enumerate(batch)
        ) + " }"
        data = graphql(query, token)
        if not data:
            raise RuntimeError("GitHub returned no repository content for the PoC gate")
        return data

    with ThreadPoolExecutor(max_workers=4) as pool:
        contents = list(pool.map(describe, batches))
    for batch, data in zip(batches, contents):
        for index, repo in enumerate(batch):
            content = data.get(f"r{index}")
            if content is None:
                continue
            full_name = str(repo.get("full_name") or "")
            repo.setdefault("description", content.get("description") or "")
            repo.setdefault("created_at", content.get("createdAt"))
            repo.setdefault("pushed_at", content.get("pushedAt"))
            repo.setdefault("stargazers_count", content.get("stargazerCount") or 0)
            repo.setdefault("fork", content.get("isFork"))
            repo.setdefault("private", content.get("isPrivate"))
            topics = [
                {"topic": {"name": str(topic)}}
                for topic in repo.get("topics") or []
                if topic
            ]
            candidate = {
                **content,
                "nameWithOwner": full_name,
                "description": repo.get("description") or "",
                "isFork": bool(repo.get("fork")),
                "private": repo.get("private"),
                "visibility": content.get("visibility") or repo.get("visibility"),
                "repositoryTopics": {"nodes": topics},
            }
            wanted = (extract_cves(f"{full_name.replace('_', ' ')} {candidate['description']} "
                                  f"{' '.join(topic_names(candidate))} {readme_text(candidate)}")
                      | reviewed_cves(full_name))
            scoped = (indexed_artifact_path(repo["_requested_url"],
                      str((content.get("defaultBranchRef") or {}).get("name") or ""))
                      if repo.get("_index_pending") else None)
            if repo.get("_index_pending"):
                owner, name = full_name.lower().split("/", 1)
                if (content.get("isFork") or repository_is_nonpublic(content)
                        or full_name.lower() in blacklist or owner == name or name.endswith(".github.io")
                        or scoped and scoped[1] and repo["_cve"] in source_artifacts.excluded_cves(full_name, scoped[1])):
                    continue
            requested = parse.urlsplit(repo["_requested_url"]) if scoped else None
            requested_parts = requested.path.strip("/").split("/") if requested else []
            pinned_file = bool(scoped and scoped[0] and scoped[1] and (
                requested.hostname == "raw.githubusercontent.com"
                or (len(requested_parts) >= 3 and requested_parts[2] in {"blob", "raw"})))
            years = {int(cve.split("-")[1]) for cve in wanted}
            if repo.get("_year"):
                years &= {repo["_year"]}
            attach_source_artifacts(candidate, {"Authorization": f"Bearer {token}"}, blacklist, cves=wanted)
            qualified = {cve for year in years for cve in qualifying_repo_cves(candidate, year, blacklist)}
            if repo.get("_cve"):
                qualified &= {repo["_cve"]}
            if len(wanted) > 5:
                # A collection's stars and latest commit describe the whole
                # repository. Only a dedicated CVE name or a reviewed artifact
                # can supply a single-CVE homepage row; retain its index links.
                qualified &= identity_cves(full_name) | {item.cve for item in reviewed_artifacts(candidate)}
            if pinned_file:
                # The indexed URL names immutable source, which can remain
                # public after the repository's current HEAD stops mentioning it.
                qualified.add(repo["_cve"])
            if not qualified:
                continue
            specific = {cve for cve in qualified if root_has_cve_artifact(candidate, cve)}
            specific.update(item.cve for item in reviewed_artifacts(candidate) if item.cve in qualified)
            choices = specific or qualified
            preferred = cve_of(repo)
            mentions = [f"CVE-{year}-{number}" for year, number in CVE_ID.findall(readme_text(candidate))]
            cve = preferred if preferred in choices else next(
                (mention for mention in mentions if mention in choices),
                max(choices, key=lambda value: tuple(map(int, value.split("-")[1:]))),
            )
            repo["cve"] = cve
            repo["_shared_repository"] = len(wanted) > 5 and cve not in identity_cves(full_name)
            entries = ((content.get("root") or {}).get("entries") or [])
            readme_path = next((path for field, path in README_PATHS.items()
                                if (content.get(field) or {}).get("text")), None)
            selected_paths = releases.artifact_paths(
                entries, cve, readme_path=readme_path, readme_qualified=True, limit=PATHS_PER_REPO,
            )
            if artifacts := reviewed_artifacts(candidate):
                matching = [item for item in artifacts if item.cve == cve]
                if matching:
                    selected_paths = sorted({item.path for item in matching})[:PATHS_PER_REPO]
                    from build_site import dedupe_source_links
                    links = dedupe_source_links([item.url for item in matching], cve)
                    if not links:
                        continue
                    repo["_artifact_url"] = (repo["_requested_url"] if repo.get("_requested_url") in links
                                              else links[0])
                    # The release date belongs to the published source URL,
                    # not to an older sibling file in the same repository.
                    selected = [item.path for item in matching if item.url == repo["_artifact_url"]]
                    code[(full_name, cve, repo["_artifact_url"])] = selected[:1]
            code[(full_name, cve)] = selected_paths
            code[full_name] = list(dict.fromkeys([*code.get(full_name, []), *selected_paths]))[:PATHS_PER_REPO]
            if repo.get("_index_pending"):
                if scoped is None:
                    continue
                path, _ = scoped
                code[(full_name, cve, repo["_requested_url"])] = [path] if path else selected_paths
                repo["_artifact_url"] = repo["_requested_url"]
                if pinned_file:
                    repo["_pinned_file"] = True
            default_revision = ((content.get("defaultBranchRef") or {}).get("target") or {}).get("oid")
            repo["revision"] = source_artifacts.pinned_revision(repo.get("_artifact_url") or "") or default_revision
            repo["id"] = content.get("databaseId") or repo.get("id")
            accepted.append(repo)
    return accepted, code


def code_pushed(
    full_names: list[str], token: str, paths: dict[str, list[str]] | None = None
) -> dict[str, str]:
    """When each repository last committed something that is not paperwork.

    A repository whose only recent commit edits the README has not shipped a
    new proof of concept, and saying it was updated an hour ago is a lie the
    whole front page is built on.
    """
    paths = paths if paths is not None else code_paths(full_names, token)
    latest: dict[str, str] = {}
    def fetch_dates(names: list[str]) -> dict[str, str]:
        found = {}
        parts = []
        for index, full_name in enumerate(names):
            history = " ".join(
                f'p{j}: history(first: 1, path: {json.dumps(path)}) {{ nodes {{ committedDate }} }}'
                for j, path in enumerate(paths[full_name])
            )
            parts.append(repository_alias(
                index, full_name,
                f"pushedAt defaultBranchRef {{ target {{ ... on Commit {{ {history} }} }} }}",
            ))
        data = graphql("query { " + " ".join(parts) + " }", token)
        for index, full_name in enumerate(names):
            repository = data.get(f"r{index}") or {}
            target = (repository.get("defaultBranchRef") or {}).get("target") or {}
            dates = [
                (target.get(f"p{j}") or {}).get("nodes", [{}])[0].get("committedDate")
                for j in range(len(paths[full_name]))
                if (target.get(f"p{j}") or {}).get("nodes")
            ]
            dates = [d for d in dates if d]
            if dates:
                # Commit clocks are user supplied; they cannot postdate the push.
                now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                ceiling = min(repository.get("pushedAt") or now, now)
                valid = [value for value in dates if value <= ceiling]
                if valid:
                    found[full_name] = max(valid)
        return found

    names = [name for name in full_names if paths.get(name)]
    batches = [names[start:start + 6] for start in range(0, len(names), 6)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        for found in pool.map(fetch_dates, batches):
            latest.update(found)
    return latest


def popularity(repo: dict) -> float:
    from build_site import trending_score
    return trending_score({"stars": repo.get("stargazers_count"), "released": repo.get("_released"),
                           "pushed": repo.get("_shipped"), "shared_repository": repo.get("_shared_repository")})


def time_ago(timestamp: str, *, at: datetime | None = None) -> str:
    moment = releases.timestamp(timestamp)
    if moment is None:
        return ""
    delta = (at if at is not None else datetime.now(timezone.utc)) - moment
    if len(timestamp) == 10:
        return f"{max(0, delta.days)}d ago"
    if delta.total_seconds() < 0:
        return "just now"
    for amount, unit in ((delta.days, "d"), (delta.seconds // 3600, "h"), (delta.seconds // 60, "m")):
        if amount > 0:
            return f"{amount}{unit} ago"
    return "just now"


def cell(value: str) -> str:
    """Keep repository text on a single markdown table cell."""
    text = " ".join(str(value or "").split()).replace("|", "/")
    return text.replace("\u2014", "-").replace("\u2013", "-")



def known_exploited() -> set[str]:
    """CVE ids CISA lists as exploited in the wild."""
    try:
        with open(KEV, encoding="utf-8") as handle:
            return {str(key).upper() for key in json.load(handle)}
    except (OSError, ValueError):
        return set()


def cve_of(repo: dict) -> str:
    text = f"{repo.get('cve') or ''} {repo.get('name') or ''} {repo.get('description') or ''}"
    return next((cve for year, number in CVE_ID.findall(text)
                 if is_valid_cve(cve := f"CVE-{year}-{number}")), "")


def own_words(repo: dict) -> str:
    """What a repository says about itself, unless that is only the CVE's number
    or a placeholder."""
    words = cell(repo.get("description"))
    remainder = CVE_ID.sub("", words).strip(" -:/")  # cell writes a pipe as a slash
    placeholder = re.fullmatch(
        r"(?i)(?:draft|todo|tbd|placeholder)(?:\s+or\s+(?:draft|todo|tbd|placeholder))*",
        remainder,
    )
    return words if remainder and not placeholder else ""


def repository_summary(repo: dict, cve: str) -> str:
    """Prefer the CVE summary when a repository only has placeholder copy."""
    return own_words(repo) or cell(nvd_description(cve)) or cell(repo.get("description"))


def shorten(text: str) -> str:
    text = cell(text)
    if len(text) <= DESC_LIMIT:
        return text
    return text[:DESC_LIMIT].rsplit(" ", 1)[0] + "\u2026"


def table_head(when: str) -> list[str]:
    return [f"| CVE | PoC | Description | Stars | {when} |", "| --- | --- | --- | --- | --- |"]


def table_row(item: dict, when: str, live: set[str] | dict, *, at: datetime | None = None) -> str:
    """One README row, drawn from the same item the feed publishes. The CVE links
    to its page once the site has one."""
    cve = item.get("cve") or ""
    page = f"[{cve}]({SITE}/{cve})" if cve in live else cve
    return (f"| {page}{f' {KEV_MARK}' if item.get('kev') else ''} | [{item.get('name')}]({item.get('url')}) "
            f"| {shorten(item.get('desc'))} | {star_cell(item.get('stars'))} | {time_ago(when, at=at)} |")


def live_pages() -> set[str] | dict:
    """The pages the site has right now."""
    from build_pages import previous_page_state
    try:
        return previous_page_state()
    except (OSError, ValueError, http.client.HTTPException) as problem:
        note(f"README without links to the CVE pages: {problem}")
        return set()


def figures() -> dict:
    """Index totals, written by hero.py from the same count the banner shows."""
    try:
        with open(STATS, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def shields(text: str) -> str:
    """Escape one field of a shields badge path.

    The path is split on single hyphens, so a hyphen inside the text has to be
    doubled before it is percent-encoded or the badge loses everything after it.
    """
    return parse.quote(text.replace("-", "--").replace("_", "__"), safe="")


def pill(label: str, value: str, colour: str, link: str) -> str:
    """A shields badge whose text is baked in at build time.

    Anything describing the index is fixed here rather than resolved when the
    page is viewed: the figure is then exactly the one the banner was drawn
    from, and it cannot degrade to "resource not found" when a lookup fails.
    """
    return (f"[![{label}](https://img.shields.io/badge/"
            f"{shields(label)}-{shields(value)}-{colour}"
            f"?style=flat-square&labelColor={INK})]({link})")


def live_pill(path: str, label: str, colour: str, link: str, stamp: str) -> str:
    """A shields badge that has to be resolved at view time.

    The stamp is ignored by shields but changes the URL every rebuild, so
    GitHub's image proxy fetches a fresh badge instead of replaying a cached one.
    """
    return (f"[![{label}](https://img.shields.io/github/{path}"
            f"?style=flat-square&label={parse.quote(label)}&color={colour}"
            f"&labelColor={INK}&_={stamp})]({link})")


def count_stamp(counts: dict) -> str:
    keys = ("total_cves", "with_pocs", "kev")
    if any(not counts.get(key) for key in keys):
        raise RuntimeError("docs/stats.json does not contain usable corpus counts")
    return "-".join(str(int(part)) for part in (ARTWORK, *(counts[key] for key in keys)))


def refresh_count_header() -> int:
    """Update only the README figures after a corpus-changing sync."""
    counts = figures()
    stamp = count_stamp(counts)
    with open(README, encoding="utf-8") as handle:
        content = handle.read()

    content, hero_replacements = re.subn(
        rf"({re.escape(HERO_URL)}\?v=)[^\"]+",
        rf"\g<1>{stamp}",
        content,
        count=1,
    )
    badges = {
        "CVEs with PoCs": pill(
            "CVEs with PoCs", f"{counts['with_pocs']:,}", SOFT,
            f"{SITE}/",
        ),
        "known exploited": pill(
            "known exploited", f"{counts['kev']:,}", EXPLOITED,
            f"{SITE}/",
        ),
    }
    badge_replacements = 0
    for label, badge in badges.items():
        content, replaced = re.subn(
            rf"\[!\[{re.escape(label)}\]\([^)]+\)\]\([^)]+\)",
            lambda _: badge,
            content,
            count=1,
        )
        badge_replacements += replaced
    if hero_replacements != 1 or badge_replacements != len(badges):
        raise RuntimeError("README count header is missing an expected field")

    with open(README, "w", encoding="utf-8") as handle:
        handle.write(content)
    print(f"Updated README counts to {stamp}")
    return 0


def header(stamp: str, synced: str) -> list[str]:
    """Everything above the tables. The banner carries a cache-busting stamp
    because GitHub proxies README images and would otherwise serve a stale copy
    of a file that is redrawn whenever the index moves."""
    counts = figures()
    home = f"{SITE}/"
    badges = [
        pill("last sync", synced, SOFT, f"https://github.com/{SLUG}/commits/main"),
        live_pill("actions/workflow/status/" + SLUG + "/hot_cves.yml", "hourly search", SOFT,
                  f"https://github.com/{SLUG}/actions/workflows/hot_cves.yml", stamp),
    ]
    if counts.get("with_pocs"):
        badges.append(pill("CVEs with PoCs", f"{counts['with_pocs']:,}", SOFT, home))
    if counts.get("kev"):
        badges.append(pill("known exploited", f"{counts['kev']:,}", EXPLOITED, home))
    badges.append(live_pill("stars/" + SLUG, "stars", SOFT,
                            f"https://github.com/{SLUG}/stargazers", stamp))
    return [
        '<div align="center">',
        "",
        f'<a href="{home}"><img src="{HERO_URL}?v={count_stamp(counts)}" alt="{BRAND}" width="100%"></a>',
        "",
        "&nbsp;".join(badges),
        "",
        f'<a href="{home}"><img src="{SEARCH_CTA_URL}" alt="Search {BRAND}" width="100%"></a>',
        "",
        "</div>",
        "",
        f"**[{BRAND}]({home})**: {DESCRIPTION} {SEARCH_GUIDE}",
        "",
    ]


FOOTER = """

## Data

Every file is plain JSON on the CDN. No key, no rate limit.

```bash
# everything the index knows about one CVE
curl -s @SITE@/CVE_list.json \\
  | jq '.[] | select(.cve == "CVE-2021-44228") | {cve, poc: (.poc | length), nuclei, msf, edb, vulhub, collections}'

# every published CVSS assessment plus vetted advisory links
curl -s @SITE@/cve_metadata.json | jq '."CVE-2021-44228"'

# likelihood of exploitation in the next 30 days
curl -s @SITE@/epss.json | jq '."CVE-2021-44228"'

# stars and last push for one PoC repository; repository keys are lowercased
curl -s @SITE@/repo_meta.json | jq '."sfewer-r7/cve-2026-55040"'
```

What CISA says is being exploited, that also has a PoC here, ranked by how
likely each is to be used next:

```bash
curl -s @SITE@/kev.json  -o kev.json
curl -s @SITE@/epss.json -o epss.json
jq -n --slurpfile kev kev.json --slurpfile epss epss.json \\
  '[$kev[0] | keys[] | select($epss[0][.]) | {cve: ., epss: $epss[0][.][0]}]
   | sort_by(-.epss) | .[:10]'
```

| Endpoint | Holds |
| --- | --- |
| [`CVE_list.json`](@SITE@/CVE_list.json) | Every CVE with a linked PoC, its description and its `poc`, `nuclei`, `msf`, `edb`, `vulhub` and `collections` links |
| [`cve_metadata.json`](@SITE@/cve_metadata.json) | CVSS v2.0, v3.0, v3.1 and v4.0 assessments from NVD and the CVE Program, with vectors and vetted advisory links |
| [`epss.json`](@SITE@/epss.json) | Exploitation probability and percentile, for nearly every CVE indexed |
| [`nuclei.json`](@SITE@/nuclei.json) | Template metadata for the CVEs covered by a runnable Nuclei check |
| [`kev.json`](@SITE@/kev.json) | CISA known exploited, keyed by CVE id |
| [`repo_meta.json`](@SITE@/repo_meta.json) | Stars and last push date per PoC repository, keys lowercased |
| [`trending_poc.json`](@SITE@/trending_poc.json) | Two independent lists in display order, `landed` by first release and `items` for Trending, plus index totals |
| [`cves/2026/CVE-2026-68138.md`](cves/2026/CVE-2026-68138.md) | Markdown copy of one CVE, one directory per year |

CVSS rows are `[version, score, severity, vector, source, assessment type]`.
Advisory rows are `[URL, NVD reference tags]`.
Repository metadata rows are `[stars, last_push_UTC_date]`. Repo stars describe
the hosting GitHub repository, including links to individual files. `N/A`
means that no public repository reading is available; a measured zero is `0`.
`published` is the CVE record publication date. When it is unavailable,
`poc_observed` records the earliest retained observation of a listed PoC.
Newest uses that fallback and labels it separately as “PoC observed”.

## Sources

A PoC is listed as soon as its code has been checked, even before its CVE record
is published.

| Source | What it contributes |
| --- | --- |
| GitHub | Repositories naming a CVE, checked for code before they are linked |
| [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | Historical repository candidates, passed through the same code and intent checks |
| [Nuclei](https://github.com/projectdiscovery/nuclei-templates) | Runnable templates that exercise the vulnerability |
| [ExploitDB](https://gitlab.com/exploit-database/exploitdb) | Archived exploits, mapped by their own CVE column |
| [Metasploit](https://github.com/rapid7/metasploit-framework) | Modules, best ranked first |
| [Vulhub](https://github.com/vulhub/vulhub) | Runnable vulnerable environments and reproduction steps |
| [afrog](https://github.com/zan8in/afrog), [Vulnerability](https://github.com/tzwlhack/Vulnerability), [0day](https://github.com/helloexp/0day), [xray](https://github.com/chaitin/xray), [Google Security Research](https://github.com/google/security-research), [GitHub Security Lab](https://github.com/github/securitylab), [Rhino Security Labs](https://github.com/RhinoSecurityLabs/CVEs), [Tenable](https://github.com/tenable/poc), [pedrib](https://github.com/pedrib/PoC) | CVE-specific templates, code and reproduction guides inside multi-CVE repositories |
| [Openwall](https://www.openwall.com/lists/), [SecLists](https://seclists.org/) and [Gist](https://gist.github.com/) | Reproducers from disclosure posts and Gists that NVD references, linked only after review |
| [EPSS](https://www.first.org/epss/) | Daily exploitation probability from FIRST |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | What is being exploited in the wild |
| [NVD](https://nvd.nist.gov/) | CVSS assessments and tagged vendor, third-party, patch and mitigation references |
| [CVE Program](https://www.cve.org/) | The CVE record, publication state and CNA references |

## Updates

| Workflow | Runs | Does |
| --- | --- | --- |
| [Find new PoCs](.github/workflows/hot_cves.yml) | hourly | Searches GitHub, refreshes stars, picks what just landed and what is trending |
| [Save PoCs to the Wayback Machine](.github/workflows/archive_pocs.yml) | hourly | Keeps a copy for the day a PoC disappears |
| [Import PoC collections](.github/workflows/sync_collections.yml) | every 6 hours | Files for a single CVE inside larger collections |
| [Import new CVEs and search older years](.github/workflows/sync_cve_pocs.yml) | daily | New and changed CVE records with their references, and one older CVE year on GitHub |
| [Update CVSS, advisories and KEV](.github/workflows/sync_metadata.yml) | daily | NVD, CVE Program, GitHub Advisories and CISA KEV, all of it again on Sundays |
| [Import PoC-in-GitHub](.github/workflows/sync_pocingithub.yml) | daily | Repositories that our own search missed |
| [Import Nuclei templates](.github/workflows/sync_nuclei.yml) | daily | New templates and changed ratings |
| [Import Exploit-DB, Metasploit and Vulhub](.github/workflows/sync_exploits.yml) | daily | New exploits, modules and environments |
| [Remove dead links](.github/workflows/audit_poc_links.yml) | daily | Repositories and files that are gone |

## Contributing

Missing PoC, wrong link, dead repository: open an issue with the CVE id and the
repository URL.
""".replace("@SITE@", SITE)


def previous_items() -> list[dict]:
    try:
        with open(TRENDING, encoding="utf-8") as handle:
            rows = json.load(handle)
    except (OSError, ValueError):
        return []
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def carried_rows(previous: list[dict], year: int, kev: set[str], ledger: dict | None = None,
                 published_pairs: set[tuple[str, str]] | None = None) -> list[dict]:
    import link_health
    from build_site import trending_score
    rows = []
    published = ({releases.key(cve, url) for cve, url in published_pairs}
                 if published_pairs is not None else None)
    for item in previous:
        url = str(item.get("url") or "")
        cve = str(item.get("cve") or "")
        try:
            identity = releases.key(cve, url)
        except ValueError:
            continue
        release = (ledger or {}).get(identity, {})
        # A corpus row removed since the previous homepage build must not be
        # carried through a transient GitHub failure. Homepage-only rows have
        # no corpus field and remain eligible for the existing fallback.
        removed = bool(published is not None and release.get("field") and identity not in published)
        withdrawn = bool(release.get("gone") and (published is None or identity not in published))
        if (item.get("trending") and item.get("year") == year and not link_health.unavailable(url)
                and not removed and not withdrawn and not source_artifacts.excluded_link_cve(cve, url)):
            row = {key: value for key, value in item.items() if key != "landed"}
            row.update(kev=row.get("cve") in kev, score=trending_score(row))
            rows.append(row)
    return sorted(rows, key=lambda row: row["score"], reverse=True)[:PER_YEAR]


def replace_file(path: str, text: str) -> None:
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=os.path.dirname(path),
                                     delete=False) as handle:
        handle.write(text)
        temporary = Path(handle.name)
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def finish(seconds: float, budget: float | None) -> int:
    status = "incomplete" if INCOMPLETE else "complete"
    title = f"Trending refresh {status} in {seconds:.0f}s"
    if budget is not None:
        title += f" of a {budget:.0f}s budget"
    print(title + (f"; incomplete: {', '.join(dict.fromkeys(INCOMPLETE))}" if INCOMPLETE else ""))
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"### {title}\n\n" + "".join(f"- {line}\n" for line in SUMMARY) + "\n")
    return PARTIAL_EXIT if INCOMPLETE else 0


def corpus_publication_pairs() -> set[tuple[str, str]]:
    return set(releases.published_pairs())


def publication_candidates(repositories: list[dict], ledger: dict,
                           corpus_pairs: set[tuple[str, str]]) -> list[dict]:
    published = {releases.key(cve, url) for cve, url in corpus_pairs}
    eligible = []
    for repo in repositories:
        identity = releases.key(cve_of(repo), artifact_link(repo)[0])
        release = ledger.get(identity, {})
        # Discovery may publish a new homepage-only artifact. It must not,
        # however, revive a previously corpus-owned link removed by a source job.
        if release.get("field") and identity not in published:
            continue
        eligible.append(repo)
    return eligible


def final_publication_pairs(items: list[dict], fresh: list[dict],
                            corpus_pairs: set[tuple[str, str]] | None = None) -> list[tuple[str, str]]:
    pairs = set(corpus_pairs if corpus_pairs is not None else corpus_publication_pairs())
    pairs.update((item["cve"], item["url"]) for item in items)
    pairs.update((cve_of(repo), artifact_link(repo)[0]) for repo in fresh)
    return sorted(pairs)


def main(*, history_limit: int = HISTORY_LIMIT, retry_history: bool = False,
         budget: float | None = None) -> int:
    import link_health
    global HISTORY_REMAINING, HISTORY_RETRY_HOURS, DEADLINE
    began = time.monotonic()
    DEADLINE = None if budget is None else began + budget - FINISH_SECONDS
    INCOMPLETE.clear()
    SUMMARY.clear()
    HISTORY_REMAINING = history_limit
    HISTORY_RETRY_HOURS = 0 if retry_history else 4
    now = datetime.now(timezone.utc)
    since = (now - timedelta(days=WINDOW_DAYS)).date().isoformat()
    current_year = now.year
    kev = known_exploited()
    previous = previous_items()
    items: list[dict] = []
    year_rows: list[tuple[int, list[dict]]] = []

    token = github_token()
    ledger = releases.load_ledger()
    fresh = just_landed(token, ledger, index_pending=unverified_index_candidates(ledger))
    corpus_pairs = corpus_publication_pairs()
    fresh = publication_candidates(fresh, ledger, corpus_pairs)
    observations = list(fresh)
    for year in range(current_year, current_year - YEARS, -1):
        started = time.monotonic()
        try:
            total, repositories = search_year(year, since)
            searched = len(repositories)
            repositories, paths = qualifying_repositories(repositories, token)
            repositories = published_repositories(repositories)
            repositories = publication_candidates(repositories, ledger, corpus_pairs)
            repositories = [repo for repo in repositories if not link_health.unavailable(artifact_link(repo)[0])]
            observations.extend(repositories)
            release_dates(repositories, token, paths, ledger)
            shipped = code_pushed(
                [str(r.get("full_name") or "") for r in repositories], token, paths
            )
        except Exception as problem:
            rows = carried_rows(previous, year, kev, ledger, corpus_pairs)
            incomplete(f"CVE-{year}", problem, f"kept {len(rows)} rows from the previous run")
        else:
            for repo in repositories:
                repo["_shipped"] = shipped.get(str(repo.get("full_name") or ""), "")
            qualified = len(repositories)
            repositories = [r for r in repositories if r["_shipped"][:10] >= since]
            repositories.sort(key=popularity, reverse=True)
            recent = len(repositories)
            repositories = repositories[:PER_YEAR]
            note(f"CVE-{year}: {total} pushed since {since}, "
                 f"{searched - qualified} rejected by artifact gate, "
                 f"{qualified - recent} without a recent artifact commit, "
                 f"{len(repositories)} published in {time.monotonic() - started:.0f}s")
            rows = []
            for repo in repositories:
                pushed = repo["_shipped"]
                cve = cve_of(repo)
                url, artifact = artifact_link(repo)
                rows.append({
                    "year": year,
                    "stars": repo.get("stargazers_count"),
                    "name": cell(repo.get("name")),
                    "url": url,
                    "artifact": artifact,
                    "shared_repository": bool(repo.get("_shared_repository")),
                    "source": parse.urlsplit(url).hostname,
                    "desc": repository_summary(repo, cve),
                    "about": own_words(repo),
                    "pushed": pushed,
                    "released": repo.get("_released"),
                    "basis": repo.get("_basis"),
                    "score": popularity(repo),
                    "trending": True,
                    "created": str(repo.get("created_at") or ""),
                    "cve": cve,
                    "kev": cve in kev,
                })
        if not rows:
            continue
        items.extend(rows)
        year_rows.append((year, rows))

    remember_repository_metadata(observations)
    # Reconcile after discovery has finished, against every link that will be
    # public in either the corpus or this homepage build. Earlier source jobs
    # can remove or restore links after the last ledger writer ran.
    ledger = releases.reconcile(ledger, final_publication_pairs(items, fresh, corpus_pairs))
    landed = ledger_landed(ledger, fresh)

    live = live_pages()
    completed_at = datetime.now(timezone.utc)
    stamp = completed_at.strftime("%Y%m%d%H%M")
    # No hyphens: they are the field separator in a shields badge path.
    synced = completed_at.strftime("%d %b %Y %H:%M UTC")
    sections = [
        [f"## Trending in {year}", "", *table_head("Updated"),
         *(table_row(row, row["pushed"], live, at=completed_at) for row in rows)]
        for year, rows in year_rows
    ]
    lines = header(stamp, synced)
    if landed:
        lines += ["## Just landed", "", *table_head("Released")]
        lookups = 0
        for repo in landed:
            cve = cve_of(repo)
            url, artifact = artifact_link(repo)
            stars = repo.get("stargazers_count")
            exploited = cve in kev
            # A day-old repository often ships without a description; the CVE's
            # own summary says more than an empty cell.
            summary = repository_summary(repo, cve)
            if not summary and cve and lookups < NVD_LOOKUPS and time_left() > 0:
                lookups += 1
                summary = cell(nvd_lookup(cve))
                time.sleep(6)
            items.append({
                "year": int(cve.split("-")[1]) if cve else current_year,
                "stars": stars,
                "name": cell(repo.get("name")),
                "url": url,
                "artifact": artifact,
                "shared_repository": bool(repo.get("_shared_repository")),
                "source": parse.urlsplit(url).hostname,
                "desc": summary,
                "pushed": repo.get("_shipped"),
                "released": repo["_released"],
                "basis": repo.get("_basis"),
                "score": popularity(repo),
                "trending": False,
                "created": str(repo.get("created_at") or ""),
                "cve": cve,
                "kev": exploited,
                "landed": True,
            })
            lines.append(table_row(items[-1], repo["_released"], live, at=completed_at))
        lines.append("")
    for index, block in enumerate(sections):
        if index == FOLDED_AFTER and len(sections) > FOLDED_AFTER:
            years = ", ".join(
                section[0].rsplit(" ", 1)[-1] for section in sections[FOLDED_AFTER:]
            )
            lines.append(f"<details>\n<summary>{years}</summary>\n")
        lines.extend(block)
        lines.append("")
    if len(sections) > FOLDED_AFTER:
        lines.append("</details>")

    # The site merges both lanes into one list, so a repository in both is
    # written once and keeps its landed flag.
    unique: dict[str, dict] = {}
    for item in items:
        kept = unique.setdefault(releases.key(item["cve"], item["url"]), item)
        if item.get("landed"):
            kept["landed"] = True
    items = sorted(unique.values(), key=lambda item: item["score"], reverse=True)
    releases.resolve_copies(ledger)
    releases.save_ledger(ledger)
    flagged = sum(1 for item in items if item["kev"])

    replace_file(README, "\n".join(lines).rstrip() + FOOTER)
    replace_file(TRENDING, json.dumps(items, ensure_ascii=False, indent=1) + "\n")
    print(f"Wrote {README} and {TRENDING} ({len(items)} repositories, {flagged} known-exploited)")
    return finish(time.monotonic() - began, budget)


if __name__ == "__main__":
    if sys.argv[1:] == ["--counts-only"]:
        raise SystemExit(refresh_count_header())
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history-limit", type=int, default=HISTORY_LIMIT)
    parser.add_argument("--retry-history", action="store_true")
    parser.add_argument("--budget-seconds", type=float,
                        help="Write the tables within this many seconds, keeping last run's rows "
                             "for any year there was no time to refresh")
    args = parser.parse_args()
    if args.history_limit < 0:
        parser.error("--history-limit must not be negative")
    if args.budget_seconds is not None and args.budget_seconds <= FINISH_SECONDS:
        parser.error(f"--budget-seconds must leave more than the {FINISH_SECONDS}s needed to write")
    raise SystemExit(main(history_limit=args.history_limit, retry_history=args.retry_history,
                          budget=args.budget_seconds))
