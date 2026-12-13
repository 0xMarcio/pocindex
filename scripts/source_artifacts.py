"""Pinned source evidence for PoCs that the repository metadata gate misses.

Only locally reviewed bytes authorize a new link. Remote names and README text
select files to inspect, never assert that those files have been reviewed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
import time
from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
REVIEWS = ROOT / "index/source_artifact_reviews.json"
CANDIDATES = ROOT / "index/source_artifact_candidates.json"
MAX_FILES = 8
MAX_BYTES = 500_000
MAX_REVIEWED_BYTES = 100_000_000
MAX_TREE = 10_000
CVE_RE = re.compile(r"(?<![A-Z0-9])CVE[-_ ](\d{4})[-_ ](\d{4,})(?![A-Z0-9])", re.I)
SOURCE_RE = re.compile(r"\.(?:c|cc|cpp|cs|go|java|js|mjs|nse|php|pl|ps1|py|rb|rs|sh|ts|asm|s|swift|lua|cna)$", re.I)
PAYLOAD_RE = re.compile(r"(?:^|[/_. -])(?:poc|pocs|exploit|exploits|expl|reproduce|reproducer|payload|trigger)(?:$|[/_. -])", re.I)
SUPPORT = {".git", "node_modules", "vendor", "third_party", "__pycache__"}
_LOCK = threading.Lock()


@dataclass(frozen=True)
class ArtifactEvidence:
    cve: str
    repository: str
    path: str
    revision: str
    sha256: str
    review_id: str
    released_at: str | None = None

    @property
    def url(self) -> str:
        return f"https://github.com/{self.repository}/blob/{self.revision}/{quote(self.path, safe='/')}"


def identity_cves(repository: str) -> set[str]:
    # Treat underscores as separators, including adjacent CVE identifiers.
    return {f"CVE-{year}-{number}" for year, number in CVE_RE.findall(repository.replace("_", " "))}


def valid_path(path: str) -> bool:
    return bool(path) and not path.startswith("/") and all(p not in {"", ".", ".."} for p in path.split("/"))


def valid_revision(revision: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", revision))


def git_blob_oid(content: bytes, expected: str) -> str | None:
    if not valid_revision(expected):
        return None
    digest = hashlib.sha1 if len(expected) == 40 else hashlib.sha256
    return digest(f"blob {len(content)}\0".encode() + content).hexdigest()


def load_reviews(path: Path | None = None) -> list[dict]:
    payload = json.loads((path or REVIEWS).read_text(encoding="utf-8"))
    if payload.get("version") != 1 or not isinstance(payload.get("reviews"), list):
        raise ValueError("Invalid source artifact review registry")
    for row in payload["reviews"]:
        if (not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(row.get("cve", "")))
                or not re.fullmatch(r"[^/]+/[^/]+", str(row.get("repository", "")))
                or not valid_path(str(row.get("path", "")))
                or not valid_revision(str(row.get("revision", "")))
                or not re.fullmatch(r"[0-9a-f]{64}", str(row.get("sha256", "")))
                or (("git_oid" in row or "bytes" in row) and (
                    not valid_revision(str(row.get("git_oid", "")))
                    or type(row.get("bytes")) is not int
                    or not 0 < row["bytes"] <= MAX_REVIEWED_BYTES))
                or row.get("official_state") != "PUBLISHED"
                or not re.fullmatch(r"[0-9a-f]{40}", str(row.get("official_record_revision", "")))
                or not re.fullmatch(r"[0-9a-f]{64}", str(row.get("official_record_sha256", "")))
                or not isinstance(row.get("companion_only", False), bool)
                or not row.get("review_basis") or not row.get("id")):
            raise ValueError("Incomplete source artifact review")
    return payload["reviews"]



def reviewed_cves(repository: str) -> set[str]:
    return {row["cve"] for row in load_reviews()
            if not row.get("companion_only") and row["repository"].lower() == repository.lower()}


def exclusion_rows() -> list[dict]:
    payload = json.loads(REVIEWS.read_text(encoding="utf-8"))
    rows = payload.get("exclusions", [])
    if not isinstance(rows, list):
        raise ValueError("Invalid source artifact exclusions")
    for row in rows:
        if (not isinstance(row, dict) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(row.get("cve", "")))
                or not row.get("repository") or not row.get("reason")
                or not valid_revision(str(row.get("revision", "")))
                or not isinstance(row.get("revision_scoped", False), bool)):
            raise ValueError("Incomplete source artifact exclusion")
    return rows


def excluded_pairs() -> set[tuple[str, str]]:
    return {(row["cve"], row["repository"].lower()) for row in exclusion_rows()
            if not row.get("revision_scoped")}


def repository_revision(repo: dict) -> str:
    return str((((repo.get("defaultBranchRef") or {}).get("target") or {}).get("oid")
                or repo.get("revision") or ""))


def pinned_revision(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    parts = parsed.path.strip("/").split("/")
    host = (parsed.hostname or "").lower()
    if (host in {"github.com", "www.github.com"} and len(parts) >= 4
            and parts[2] == "tree"):
        revision = parts[3]
    elif (host in {"github.com", "www.github.com"} and len(parts) >= 5
          and parts[2] in {"blob", "raw"}):
        revision = parts[3]
    elif host == "raw.githubusercontent.com" and len(parts) >= 4:
        revision = parts[2]
    else:
        return None
    return revision if valid_revision(revision) else None


def excluded_cves(repository: str, revision: str | None = None) -> set[str]:
    return {row["cve"] for row in exclusion_rows()
            if row["repository"].lower() == repository.lower()
            and (not row.get("revision_scoped") or revision == row["revision"])}


def excluded_link_cve(cve: str, url: str, *, candidates: dict | None = None) -> bool:
    """Apply a scoped exclusion only to its inspected repository revision."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    parts = parsed.path.strip("/").split("/")
    if host not in {"github.com", "www.github.com", "raw.githubusercontent.com"} or len(parts) < 2:
        return False
    repository = "/".join(parts[:2])
    revision = pinned_revision(url)
    if revision is None and host in {"github.com", "www.github.com"} and len(parts) == 2:
        rows = candidates if candidates is not None else _load_candidates(CANDIDATES)["repositories"]
        row = rows.get(repository.lower(), {})
        if cve in row.get("cves", []):
            revision = row.get("revision")
    return cve in excluded_cves(repository, revision)


def approved_cves_for_artifact(repository: str, path: str, source: bytes, *,
                               reviews: list[dict] | None = None) -> set[str]:
    """Exact author/path/content exceptions for strict collection attribution."""
    digest = hashlib.sha256(source).hexdigest()
    return {row["cve"] for row in (load_reviews() if reviews is None else reviews)
            if not row.get("companion_only") and row["repository"].lower() == repository.lower() and row["path"] == path
            and row["sha256"] == digest}


def reviewed_blob_identity(repository: str, path: str, *, revision: str | None = None,
                           cves: Collection[str] | None = None, oid: str | None = None,
                           size: int | None = None, include_companions: bool = True,
                           reviews: Collection[dict] | None = None) -> dict | None:
    """Return one locally reviewed blob identity without reading remote bytes."""
    allowed = set(cves) if cves is not None else None
    rows = [row for row in (load_reviews() if reviews is None else reviews)
            if row["repository"].lower() == repository.lower() and row["path"] == path
            and (revision is None or row["revision"] == revision)
            and (allowed is None or row["cve"] in allowed)
            and (include_companions or not row.get("companion_only"))
            and type(row.get("bytes")) is int and 0 < row["bytes"] <= MAX_REVIEWED_BYTES
            and valid_revision(str(row.get("git_oid", "")))
            and (oid is None or row["git_oid"] == oid)
            and (size is None or row["bytes"] == size)]
    identities = {(row["sha256"], row["bytes"], row["git_oid"]) for row in rows}
    if len(identities) != 1:
        return None
    sha256, reviewed_size, git_oid = identities.pop()
    return {"sha256": sha256, "bytes": reviewed_size, "git_oid": git_oid,
            "cves": sorted({row["cve"] for row in rows
                            if (row["sha256"], row["bytes"], row["git_oid"])
                            == (sha256, reviewed_size, git_oid)})}


def _evidence(repository: str, revision: str, artifacts: list[dict], cves: set[str], reviews: list[dict]) -> tuple[ArtifactEvidence, ...]:
    approved: dict[tuple[str, str], list[dict]] = {}
    for row in reviews:
        if not row.get("companion_only") and row["repository"].lower() == repository.lower():
            approved.setdefault((row["cve"], row["sha256"]), []).append(row)
    result = []
    for artifact in artifacts:
        if not valid_path(str(artifact.get("path", ""))):
            continue
        for cve in sorted(cves):
            matches = approved.get((cve, artifact.get("sha256")), [])
            if matches:
                review = next((r for r in matches if r["repository"].lower() == repository.lower()
                               and r["path"] == artifact["path"]), matches[0])
                # Preserve the reviewed revision and its sibling context. A
                # copied harness alone is not evidence for another repository.
                result.append(ArtifactEvidence(cve, review["repository"], review["path"], review["revision"],
                                               artifact["sha256"], review["id"], review.get("released_at")))
    return tuple(result)


def reviewed_artifacts(repo: dict) -> tuple[ArtifactEvidence, ...]:
    """Only the local collector can attach typed evidence; JSON cannot forge it."""
    name = str(repo.get("nameWithOwner") or "")
    return tuple(item for item in (repo.get("_source_artifacts") or ())
                 if isinstance(item, ArtifactEvidence) and item.repository.lower() == name.lower()
                 and item.cve not in excluded_cves(name, repository_revision(repo))
                 and item.cve not in excluded_cves(name, item.revision))


def approved_artifact_links(repo: dict, cve: str) -> list[str]:
    return sorted({item.url for item in reviewed_artifacts(repo) if item.cve == cve})


def _load_candidates(path: Path) -> dict:
    if not path.exists():
        return {"version": 1, "repositories": {}}
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("version") != 1 or not isinstance(payload.get("repositories"), dict):
        raise ValueError("Invalid source artifact candidate state")
    return payload


def _save_candidate(path: Path, name: str, row: dict) -> None:
    with _LOCK:
        payload = _load_candidates(path)
        payload["repositories"][name.lower()] = row
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary.replace(path)


class InspectionDeferred(Exception):
    pass


def pending_reviewed_names(limit: int = 16, *, cves: set[str] | None = None,
                           blacklist: Collection[str] = ()) -> list[str]:
    reviews = load_reviews()
    known = {row["repository"].lower() for row in reviews
             if not row.get("companion_only") and (cves is None or row["cve"] in cves)}
    with _LOCK:
        rows = _load_candidates(CANDIDATES)["repositories"]
    pending = []
    blocked = {value.lower() for value in blacklist}
    for name in known:
        if name in blocked:
            continue
        row = rows.get(name, {})
        primary_cves = {review["cve"] for review in reviews
                        if review["repository"].lower() == name and not review.get("companion_only")}
        rules = [review for review in reviews
                 if review["repository"].lower() == name and review["cve"] in primary_cves]
        digest = hashlib.sha256(json.dumps(rules, sort_keys=True).encode()).hexdigest()
        if not row or row.get("scan_complete") is False or row.get("review_set_sha256") != digest:
            pending.append((row.get("last_checked_at") or row.get("last_attempt_at") or "", name))
    return [name for _, name in sorted(pending)[:limit]]


def mark_pending_checked(names: list[str]) -> None:
    """Rotate inaccessible replay entries without pretending their scans finished."""
    with _LOCK:
        rows = _load_candidates(CANDIDATES)["repositories"]
    now = datetime.now(timezone.utc).isoformat()
    for name in names:
        row = rows.get(name.lower(), {})
        _save_candidate(CANDIDATES, name, {**row, "scan_complete": False, "last_checked_at": now})


class InspectionBudget:
    def __init__(self, requests: int = 64, seconds: float = 120):
        self.remaining = requests
        self.exhausted = False
        self.deadline = time.monotonic() + seconds

    def fetch(self, fetch_json, name: str, url: str, **kwargs):
        remaining_time = self.deadline - time.monotonic()
        if self.exhausted or self.remaining <= 0 or remaining_time <= 0:
            raise InspectionDeferred("budget_deferred")
        self.remaining -= 1
        kwargs["timeout"] = min(15, remaining_time)
        try:
            return fetch_json(url, **kwargs)
        except HTTPError as exc:
            if exc.code in {403, 429} and str((exc.headers or {}).get("X-RateLimit-Remaining")) == "0":
                self.exhausted = True
                raise InspectionDeferred("rate_limited") from exc
            raise


_AUTOMATIC_BUDGET: InspectionBudget | None = None


def automatic_budget() -> InspectionBudget:
    global _AUTOMATIC_BUDGET
    if _AUTOMATIC_BUDGET is None:
        _AUTOMATIC_BUDGET = InspectionBudget()
    return _AUTOMATIC_BUDGET


def inspect_repository(repo: dict, cves: set[str], readme: str, fetch_json, headers: dict,
                       *, reviews_path: Path | None = None, candidates_path: Path | None = None,
                       persist: bool = True, budget: InspectionBudget | None = None) -> tuple[ArtifactEvidence, ...]:
    """Verify reviewed paths first; retain bounded deferred work without rejecting it."""
    name = str(repo.get("nameWithOwner") or "")
    reviews = [r for r in load_reviews(reviews_path) if r["repository"].lower() == name.lower()]
    known = {row["cve"] for row in reviews if not row.get("companion_only")}
    cves = set(cves) & (identity_cves(name) | known)
    if not cves or repo.get("isFork") or ("defaultBranchRef" in repo and repo["defaultBranchRef"] is None):
        return ()
    reviews = [r for r in reviews if r["cve"] in cves]
    state_path = candidates_path or CANDIDATES
    with _LOCK:
        cached = _load_candidates(state_path)["repositories"].get(name.lower()) or {}
    revision = str(((repo.get("defaultBranchRef") or {}).get("target") or {}).get("oid") or "")
    review_set = hashlib.sha256(json.dumps(reviews, sort_keys=True).encode()).hexdigest()
    artifacts, skipped_paths, known_checked = [], set(), set()
    reviewed_binary = {(row["path"], row["sha256"]) for row in reviews}
    attempted = False
    status, complete = "needs_review", False

    def read(url, *, allow_not_found=False):
        nonlocal attempted
        prior = budget.remaining if budget else None
        try:
            if budget:
                return budget.fetch(fetch_json, name, url, headers=headers, allow_not_found=allow_not_found)
            attempted = True
            return fetch_json(url, headers=headers, allow_not_found=allow_not_found)
        finally:
            if budget and budget.remaining != prior:
                attempted = True

    def accept_blob(path, size, oid, blob):
        if (not isinstance(size, int) or not 0 < size <= MAX_BYTES
                or not valid_revision(str(oid or ""))):
            raise RuntimeError(f"Invalid blob identity for {name}/{path}")
        if blob.get("encoding") != "base64" or not isinstance(blob.get("content"), str):
            raise RuntimeError(f"Incomplete source blob for {name}/{path}")
        raw = base64.b64decode("".join(blob["content"].split()), validate=True)
        if len(raw) != size:
            raise RuntimeError(f"Source blob size mismatch for {name}/{path}")
        if git_blob_oid(raw, oid) != oid:
            raise RuntimeError(f"Source blob identity mismatch for {name}/{path}")
        digest = hashlib.sha256(raw).hexdigest()
        if b"\0" in raw and (path, digest) not in reviewed_binary:
            skipped_paths.add(path)
        else:
            artifacts.append({"path": path, "sha256": digest, "bytes": len(raw)})

    try:
        if not revision:
            try:
                commit = read(f"https://api.github.com/repos/{name}/commits/HEAD", allow_not_found=True)
            except HTTPError as exc:
                if exc.code != 409:
                    raise
                commit = None
            if commit is None:
                return ()
            revision = str(commit.get("sha") or "")
        if not valid_revision(revision):
            raise RuntimeError(f"Invalid artifact revision for {name}")
        same_revision = cached.get("revision") == revision
        if same_revision:
            artifacts = list(cached.get("artifacts", []))
            skipped_paths = set(cached.get("skipped_paths", []))
            known_checked = set(cached.get("known_checked", []))
        same_rules = cached.get("review_set_sha256") == review_set
        if same_revision and same_rules and cves <= set(cached.get("cves", [])):
            if cached.get("scan_complete", True) or cached.get("status") == "tree_limited":
                if persist and cached.get("status") == "tree_limited":
                    _save_candidate(state_path, name, {**cached, "last_checked_at": datetime.now(timezone.utc).isoformat()})
                return _evidence(name, revision, artifacts, cves, reviews)
        known_paths = {r["path"] for r in reviews}
        if same_revision and not same_rules:
            artifacts = [row for row in artifacts if row["path"] not in known_paths]
            skipped_paths.difference_update(known_paths)
            known_checked.difference_update(known_paths)
        inspected = {a["path"] for a in artifacts} | skipped_paths
        pending_paths = sorted(known_paths - known_checked - inspected)
        for path in pending_paths[:MAX_FILES]:
            blob = read(f"https://api.github.com/repos/{name}/contents/{quote(path, safe='/')}?ref={revision}", allow_not_found=True)
            if blob is not None and not isinstance(blob, (dict, list)):
                raise RuntimeError(f"Incomplete source contents for {name}/{path}")
            if isinstance(blob, dict) and blob.get("type") not in {"file", "dir", "symlink", "submodule"}:
                raise RuntimeError(f"Incomplete source contents for {name}/{path}")
            if isinstance(blob, dict) and blob.get("type") == "file":
                size = blob.get("size")
                if isinstance(size, int) and 0 < size <= MAX_BYTES:
                    accept_blob(path, size, blob.get("sha"), blob)
                elif isinstance(size, int) and size > MAX_BYTES:
                    # Previously reviewed large bytes can be matched by their
                    # immutable Git blob identity without fetching the archive.
                    digests = {row["sha256"] for row in reviews
                               if row["path"] == path and row.get("bytes") == size
                               and row.get("git_oid") == blob.get("sha")}
                    if len(digests) == 1:
                        artifacts.append({"path": path, "sha256": digests.pop(), "bytes": size})
                    else:
                        skipped_paths.add(path)
            known_checked.add(path)
        if len(pending_paths) > MAX_FILES:
            raise InspectionDeferred("file_limited")
        expected = {(r["cve"], r["sha256"]) for r in reviews if not r.get("companion_only")}
        matched = {(item.cve, item.sha256) for item in _evidence(name, revision, artifacts, cves, reviews)}
        companions = {(r["path"], r["sha256"]) for r in reviews if r.get("companion_only")}
        verified = {(item["path"], item["sha256"]) for item in artifacts}
        if expected and expected <= matched and companions <= verified:
            complete = True
        else:
            tree = read(f"https://api.github.com/repos/{name}/git/trees/{revision}?recursive=1")
            if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list) or not isinstance(tree.get("truncated"), bool):
                raise RuntimeError(f"Incomplete artifact tree for {name}")
            if tree["truncated"] or len(tree["tree"]) > MAX_TREE:
                raise InspectionDeferred("tree_limited")
            eligible = []
            for entry in tree["tree"]:
                path = str(entry.get("path") or "")
                if entry.get("type") != "blob" or entry.get("mode") not in {"100644", "100755"} or not valid_path(path):
                    continue
                if any(part.lower() in SUPPORT for part in path.split("/")[:-1]):
                    continue
                size = entry.get("size")
                if not isinstance(size, int) or not 0 < size <= MAX_BYTES:
                    continue
                named = bool(PAYLOAD_RE.search(path)) or bool(identity_cves(path) & cves)
                mentioned = path.lower() in readme.lower()
                if path not in known_paths and not ((SOURCE_RE.search(path) or (named and not Path(path).suffix)) and (named or mentioned)):
                    continue
                eligible.append((path not in known_paths, not mentioned, not named, path.count("/"), path, entry))
            inspected = {a["path"] for a in artifacts} | skipped_paths
            eligible = [item for item in eligible if item[-2] not in inspected]
            for *_, path, entry in sorted(eligible)[:MAX_FILES]:
                blob = read(f"https://api.github.com/repos/{name}/git/blobs/{entry.get('sha')}")
                accept_blob(path, entry["size"], entry.get("sha"), blob)
            complete = len(eligible) <= MAX_FILES
            if not complete:
                status = "file_limited"
    except InspectionDeferred as deferred:
        status = str(deferred)
    evidence = _evidence(name, revision, artifacts, cves, reviews)
    if complete:
        status = "reviewed" if evidence else "needs_review" if artifacts or skipped_paths else "no_candidate_artifact"
    observed = datetime.now(timezone.utc).isoformat()
    row = {"revision": revision, "cves": sorted(cves), "artifacts": artifacts,
           "skipped_paths": sorted(skipped_paths), "known_checked": sorted(known_checked), "review_set_sha256": review_set,
           "status": status, "first_observed_at": cached.get("first_observed_at") or observed,
           "revision_observed_at": observed, "last_attempt_at": observed if attempted else cached.get("last_attempt_at"),
           "last_checked_at": observed if attempted else cached.get("last_checked_at"),
           "scan_limited": not complete, "scan_complete": complete}
    if persist:
        _save_candidate(state_path, name, row)
    return evidence
