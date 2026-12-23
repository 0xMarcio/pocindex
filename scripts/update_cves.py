#!/usr/bin/env python3
"""Discover CVE proof-of-concept links and update the repository."""

from __future__ import annotations

import argparse
import base64
import binascii
import http.client
import hashlib
import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from bisect import bisect_left, bisect_right
from collections import defaultdict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, as_completed, wait
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Collection, Iterable, Iterator
from urllib import error, request
from urllib.parse import quote, urlencode, urlparse

import source_artifacts

ROOT = Path(__file__).resolve().parents[1]
CVES = ROOT / "cves"
INDEX = ROOT / "index"
GITHUB_LIST = INDEX / "github.txt"
REFERENCE_LIST = INDEX / "references.txt"
VERIFIED_REFERENCE_LIST = INDEX / "reference_pocs.txt"
BLACKLIST_FILE = INDEX / "blacklist.txt"
ADVISORY_FILE = INDEX / "advisory_hosts.txt"
STATE_FILE = ROOT / ".github" / "cve_sync_state.json"
KEV_FILE = INDEX / "kev.json"
DATES_FILE = INDEX / "cve_dates.json"
RECORD_STATE_FILE = INDEX / "cve_record_state.json"
DISCOVERY_STATE_FILE = INDEX / "github_discovery_state.json"
DISCOVERY_WINDOW_DAYS = 7
README_BACKLOG_HOURS = 3
README_OVERLAP = timedelta(hours=2)
README_BACKLOG_CANDIDATE_LIMIT = 900
SEARCH_INSTABILITY_SPLIT_LIMIT = 64
HIDDEN_LIMIT = 5   # places in one search that GitHub may leave empty
PUSHED_NAME_CANDIDATE_LIMIT = 64
DESCRIPTION_CANDIDATE_LIMIT = 32
RECORD_RETRY_INTERVAL = timedelta(minutes=30)
RECORD_STATUS_RE = re.compile(r"^<!-- CVE record: ([A-Z]+) -->\r?$", re.MULTILINE)
PENDING_DESCRIPTION = "Official CVE details are pending."

GITHUB_GRAPHQL_URL = "https://api.github.com/graphql"
CVE_API_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"
CVE_ID_API_URL = "https://cveawg.mitre.org/api/cve-id/{cve_id}"
CVELIST_DELTA_LOG_URL = (
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
)

CVE_RE = re.compile(r"\bCVE[-_ ](?P<year>\d{4})[-_ ](?P<number>\d{4,})\b", re.IGNORECASE)
# A repository that calls itself an exploit in Chinese is still an exploit;
# an English-only vocabulary quietly reads every one of them as "not a PoC".
# CJK terms sit outside the \b group because CJK has no word boundaries.
POC_RE = re.compile(
    r"\b(?:pocs?|exploits?|exploitation|proof[ _-]*of[ _-]*concept|"
    r"repro(?:ducer|duction|duce)?|payload|"
    r"prueba[ _-]*de[ _-]*concepto|explotaci(?:on|ón)|"
    r"explora(?:cao|ção)|preuve[ _-]*de[ _-]*concept)\b"
    r"|漏洞利用|漏洞复现|复现|利用代码|利用脚本|攻击脚本|驗證程式|検証コード"
    r"|эксплойт|익스플로잇",
    re.IGNORECASE,
)
MIXED_PURPOSE_POC_RE = re.compile(
    r"\bdetect(?:ion|ing)?\b\s*(?:[&+/]|\band\b)\s*(?:"
    r"pocs?|proof[ _-]*of[ _-]*concept|repro(?:ducer|duction|duce)?|"
    r"exploits?\b(?!\s+(?:attempts?|detection|monitoring|prevention|signatures?|traffic))|"
    r"exploitation\b(?!\s+(?:attempts?|detection|monitoring|prevention|signatures?|traffic)))",
    re.IGNORECASE,
)
NON_ACTIONABLE_POC_RE = re.compile(
    r"\b(?:no|not|without|never)\b(?:\W+\w+){0,3}\W+"
    r"(?:pocs?|proof[ _-]*of[ _-]*concept|repro(?:ducer|duction|duce)?|exploits?|exploitation|payloads?)\b|"
    r"\b(?:block(?:s|ed|ing)?|detect(?:s|ed|ing|ion)?|hunt(?:s|ed|ing)?|monitor(?:s|ed|ing)?|"
    r"prevent(?:s|ed|ing|ion)?|protect(?:s|ed|ing|ion)?|verif(?:y|ies|ied|ying|ication))\b"
    r"(?:\W+\w+){0,3}\W+(?:exploits?|exploitation|payloads?)\b|"
    r"\b(?:exploits?|exploitation|payloads?)\b\s+(?:attempts?|detection|detectors?|hunting|"
    r"indicators?|monitoring|prevention|scanners?|signatures?|traffic)\b|"
    r"\bpocs?\b\s+(?:detection|detectors?|hunting|index|lookup|monitoring|rules?|triage)\b",
    re.IGNORECASE,
)
POC_ABSENCE_RE = re.compile(
    r"\b(?:no|not|without|never)\b(?:\W+\w+){0,3}\W+"
    r"(?:pocs?|proof[ _-]*of[ _-]*concept|repro(?:ducer|duction|duce)?|exploits?|exploitation|payloads?)\b",
    re.IGNORECASE,
)
CODE_FILE_RE = re.compile(
    r"\.(?:c|cc|cpp|cs|go|java|js|mjs|nse|php|pl|ps1|py|rb|rs|sh|ts)$",
    re.IGNORECASE,
)
NON_POC_RE = re.compile(
    r"(?:\b(?:advisory|aggregat(?:ion|or)|analysis|ansible|audits?|block(?:s|ed|er|ing)?|blog|"
    r"bookmark|challenge|cheat[ _-]*sheets?|check(?:s|er|ing)?|collection|corpus|course|ctf|"
    r"dataset|defen(?:ce|se|sive)|detect(?:s|ed|ing|ion|or)?|dfir|dorks?|epss|exam(?:en)?|feed|finder|framework|"
    r"github[ _-]*stars|hardening|hub|hunting|investigation|"
    r"honeypot|intelligence|ioc|lab|list|lookup|mitigat(?:es?|ed|ing|ion|or)|model(?:er|ing)|"
    r"monitor(?:ing)?|notes?|oscp|papers?|patch(?:es|ed|ing)?|pentest|portfolio|prediction|"
    r"pre[ _-]*checks?|prevent(?:s|ed|ing|ion|ive)?|profile|protect(?:s|ed|ing|ion|ive)|"
    r"remediat(?:e|ion)|reports?|"
    r"resources?|rules?|scan(?:s|ner|ning)?|self[ _-]*assess(?:ment)?|shield|signature|suggester|templates?|toolkit|"
    r"training|triage|tutorial|validat(?:e|ion|or)|verif(?:y|ier|ication)|walkthrough|wazuh|"
    r"workarounds?|fix(?:es|ed|ing)?|"
    r"write[ _-]*ups?)\b|searchpoc|watchdog)",
    re.IGNORECASE,
)
SECTION_RE_TEMPLATE = r"(?m)^({header}[ \t]*\r?\n)(.*?)(?=^#### |^### |\Z)"
USER_AGENT = "0xMarcio-cve-poc-sync"
README_PATHS = {
    "readmeMd": "README.md", "readmeUpper": "README.MD", "readmeRst": "README.rst", "readmeBare": "README",
    "readmeTitle": "Readme.md", "readmeLower": "readme.md", "readmeLowerRst": "readme.rst",
    "readmeMarkdown": "README.markdown", "readmeLowerMarkdown": "readme.markdown",
    "readmeText": "README.txt", "readmeLowerText": "readme.txt",
}
README_FIELDS = "\n".join(
    f'{field}: object(expression: "HEAD:{path}") {{ __typename ... on Blob {{ oid text isBinary isTruncated }} }}'
    for field, path in README_PATHS.items()
)

GITHUB_SEARCH_QUERY = """
query($query: String!, $cursor: String) {
  search(type: REPOSITORY, query: $query, first: 100, after: $cursor) {
    repositoryCount
    pageInfo { hasNextPage endCursor }
    nodes {
      ... on Repository {
        nameWithOwner
        url
        description
        isArchived
        isFork
        isPrivate
        visibility
        pushedAt
        defaultBranchRef { target { oid } }
        repositoryTopics(first: 20) { nodes { topic { name } } }
      }
    }
  }
  rateLimit { cost remaining resetAt }
}
"""


@dataclass
class CVEDetails:
    description: str
    products: list[str]
    versions: list[str]
    vulnerabilities: list[str]
    title: str = ""
    vendors: list[str] = field(default_factory=list)
    record_status: str = "PUBLISHED"


@dataclass
class SyncStats:
    created: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def stable_unique(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def poc_link_key(url: str) -> str:
    parsed = urlparse(url)
    if (parsed.hostname or "").lower() not in {"github.com", "www.github.com"}:
        return url.rstrip("/")
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        return url
    repo = f"{parts[0]}/{parts[1]}".lower()
    suffix = "/" + "/".join(parts[2:]) if len(parts) > 2 else ""
    return f"github:{repo}{suffix}?{parsed.query}#{parsed.fragment}"


def stable_unique_poc_links(values: Iterable[str]) -> list[str]:
    import link_health
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        key = poc_link_key(value)
        if value and key not in seen and not link_health.unavailable(value):
            seen.add(key)
            result.append(value)
    return result


def is_valid_cve(cve_id: str) -> bool:
    match = re.fullmatch(r"CVE-(\d{4})-(\d{4}|[1-9]\d{4,})", cve_id, re.IGNORECASE)
    if not match:
        return False
    return 1999 <= int(match.group(1)) <= 2100


def extract_cves(text: str | None, year: int | None = None) -> set[str]:
    result: set[str] = set()
    for match in CVE_RE.finditer(text or ""):
        match_year = int(match.group("year"))
        if year is not None and match_year != year:
            continue
        cve_id = f"CVE-{match_year}-{match.group('number')}"
        if is_valid_cve(cve_id):
            result.add(cve_id)
    return result


def load_blacklist(path: Path = BLACKLIST_FILE) -> set[str]:
    if not path.exists():
        return set()
    return {
        line.strip().lower()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }


def load_advisory_hosts(path: Path = ADVISORY_FILE) -> tuple[str, ...]:
    """Destinations that only publish patch notices, never exploit code."""
    if not path.exists():
        return ()
    return tuple(
        line.strip().lower()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


def is_advisory(url: str, rules: Collection[str]) -> bool:
    trimmed = re.sub(r"^https?://(?:www\.)?", "", url.strip().lower())
    return any(trimmed.startswith(rule) for rule in rules)


ADVISORY_HOSTS = load_advisory_hosts()


def is_blacklisted_repo(full_name: str, blacklist: Collection[str]) -> bool:
    return full_name.lower() in blacklist


def normalise_identity(text: str) -> str:
    return re.sub(r"[_-]+", " ", text)


def github_repo_from_url(url: str) -> str:
    parsed = urlparse(url)
    if (parsed.hostname or "").lower() != "github.com":
        return ""
    parts = [part for part in parsed.path.split("/") if part]
    return "/".join(parts[:2]) if len(parts) >= 2 else ""


def github_url_is_profile_root(url: str) -> bool:
    parsed = urlparse(url)
    if (parsed.hostname or "").lower() != "github.com":
        return False
    parts = [part for part in parsed.path.split("/") if part]
    return len(parts) == 2 and parts[0].lower() == parts[1].lower()


def github_url_is_ambiguous_root(url: str, cve_id: str) -> bool:
    parsed = urlparse(url)
    if (parsed.hostname or "").lower() != "github.com":
        return False
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) != 2:
        return False
    identity = normalise_identity(f"{parts[0]} {parts[1]}")
    if not NON_POC_RE.search(identity):
        return False
    return not (
        cve_id in extract_cves(identity)
        and POC_RE.search(identity)
    )


class RecoveredReadmeText(str):
    def __new__(cls, text: str, exclusion_text: str, markers: tuple[str, ...]) -> RecoveredReadmeText:
        value = super().__new__(cls, text)
        value.exclusion_text = exclusion_text
        value.markers = markers
        return value


def readme_text(repo: dict[str, Any]) -> str:
    parts: list[str] = []
    exclusions: list[str] = []
    seen: set[str] = set()
    markers: set[str] = set()
    for key in README_PATHS:
        value = repo.get(key)
        if (isinstance(value, dict) and value.get("isBinary") is not True
                and isinstance(value.get("text"), str) and value["text"]
                and value["text"] not in seen):
            part = value["text"]
            seen.add(part)
            parts.append(part)
            if isinstance(part, RecoveredReadmeText):
                exclusions.append(part.exclusion_text)
                markers.update(part.markers)
            else:
                word, separator = value.get("_invalid_utf8_markers", (None, None))
                exclusions.append(part.replace(word, " ").replace(separator, " ") if word else part)
                if word:
                    markers.update((word, separator))
    text = "\n".join(parts)
    return (RecoveredReadmeText(text, "\n".join(exclusions), tuple(sorted(markers)))
            if markers else text)


def readme_blob_fields_valid(value: dict[str, Any]) -> bool:
    return (type(value.get("isBinary")) is bool
            and type(value.get("isTruncated")) is bool
            and "text" in value
            and (value["text"] is None or isinstance(value["text"], str)))


def readme_objects_complete(repo: dict[str, Any], *, require_fields: bool = False) -> bool:
    """Reject partial GraphQL README content before it becomes PoC evidence."""
    for field in README_PATHS:
        if require_fields and field not in repo:
            return False
        value = repo.get(field)
        if value is None:
            continue
        if not isinstance(value, dict):
            return False
        kind = value.get("__typename")
        if kind == "Blob":
            if not readme_blob_fields_valid(value):
                return False
            if not value["isBinary"] and (value["isTruncated"] or not isinstance(value.get("text"), str)):
                return False
        elif kind not in {"Tree", "Commit"} or value.get("text") is not None:
            return False
    return True


def readme_root_types(repo: dict[str, Any]) -> dict[str, str] | None:
    if "defaultBranchRef" not in repo:
        return None
    branch = repo["defaultBranchRef"]
    if branch is not None and (not isinstance(branch, dict)
            or not isinstance(branch.get("target"), dict)
            or not source_artifacts.valid_revision(str(branch["target"].get("oid") or ""))):
        return None
    root = repo.get("root")
    if branch is None:
        if root is not None:
            return None
        entries = []
    elif not isinstance(root, dict) or not isinstance(root.get("entries"), list):
        return None
    else:
        entries = root["entries"]
    if (any(not isinstance(entry, dict) or not isinstance(entry.get("name"), str)
            or not source_artifacts.valid_path(entry["name"]) or "/" in entry["name"]
            or not isinstance(entry.get("type"), str)
            or entry["type"] not in {"blob", "tree", "commit"} for entry in entries)
            or len({entry["name"] for entry in entries}) != len(entries)):
        return None
    return {entry["name"]: entry["type"] for entry in entries}


def readme_repository_complete(repo: dict[str, Any]) -> bool:
    root_types = readme_root_types(repo)
    if root_types is None:
        return False
    branch = repo["defaultBranchRef"]
    for field, path in README_PATHS.items():
        if field not in repo:
            return False
        value = repo[field]
        if branch is None or path not in root_types:
            if value is not None:
                return False
        elif not isinstance(value, dict):
            return False
        elif value.get("__typename") != {"blob": "Blob", "tree": "Tree", "commit": "Commit"}[root_types[path]]:
            return False
        elif not readme_objects_complete({field: value}):
            return False
    return True


def topic_names(repo: dict[str, Any]) -> list[str]:
    topics = repo.get("repositoryTopics") or {}
    names: list[str] = []
    for node in topics.get("nodes") or []:
        name = ((node or {}).get("topic") or {}).get("name")
        if name:
            names.append(str(name))
    return names


def root_entry_names(repo: dict[str, Any]) -> list[str]:
    root = repo.get("root") or {}
    return [
        str(entry.get("name") or "")
        for entry in root.get("entries") or []
        if entry.get("name")
    ]


def root_has_poc_artifact(repo: dict[str, Any], cve_id: str) -> bool:
    if root_has_cve_artifact(repo, cve_id):
        return True
    for name in root_entry_names(repo):
        if name.lower().startswith(("readme", "license", "security")):
            continue
        if POC_RE.search(normalise_identity(name)) and not re.search(
            r"\btriage\b", normalise_identity(name), re.I,
        ):
            return True
    return False


def root_has_cve_artifact(repo: dict[str, Any], cve_id: str) -> bool:
    year, number = cve_id.split("-")[1:]
    cve_pattern = re.compile(
        rf"\bCVE[-_ ]{re.escape(year)}[-_ ]{re.escape(number)}\b",
        re.IGNORECASE,
    )
    for name in root_entry_names(repo):
        if name.lower().startswith(("readme", "license", "security")):
            continue
        if cve_pattern.search(name):
            return True
    return False


def root_has_code(repo: dict[str, Any]) -> bool:
    return any(CODE_FILE_RE.search(name) for name in root_entry_names(repo))


TEXT_ONLY_RE = re.compile(
    r"^(?:readme|license|licence|security|contributing|changelog|code_of_conduct|"
    r"\.gitignore|\.gitattributes|funding\.yml)(?:\.|$)|\.(?:md|txt|rst)$",
    re.IGNORECASE,
)
PAYLOAD_RE = re.compile(r"```|~~~|^ {4}\S", re.MULTILINE)
COMMAND_RE = re.compile(
    r"\b(?:curl|wget|python3?|php|perl|ruby|nc|ncat|bash|msfconsole|nuclei|sqlmap|"
    r"GET /|POST /|PUT /)\b|https?://[^\s)]*\?"
)
RUNNER_RE = re.compile(
    r"^\s*(?:[$>]\s*)?(?:(?:python3?|py|php|perl|ruby|node|bash|sh|pwsh|powershell)\s+|"
    r"(?:go\s+run|cargo\s+run)\s+|(?:\./|\.\\))",
    re.IGNORECASE,
)
ACTIVE_RUN_RE = re.compile(
    r"(?:^|\s)--(?:cmd|command|exec(?:ute)?|reverse[ _-]*shell|shell)(?:\s|=|$)|"
    r"\b(?:exec|reverse[ _-]*shell)\b",
    re.IGNORECASE,
)
LOCAL_DIAGNOSTIC_RE = re.compile(
    r"\b(?:os\.(?:system|popen)|subprocess\.(?:run|call|check_output|Popen))\s*\(\s*"
    r"(?:\[\s*)?['\"](?:id|whoami|uname(?:\s+-a)?)['\"]",
    re.IGNORECASE,
)


def repo_is_bare(repo: dict[str, Any], readme: str) -> bool:
    """Nothing runnable, and nothing that says how.

    A sample of two hundred indexed repositories held fourteen with a bare
    README or none at all: empty shells, placeholders, a link to a paywall.
    Anything with a directory, a file that is not documentation, a file named
    for the CVE or as a PoC, or a README that carries a code block, a command,
    a request or a real write-up is not bare. Where the root is unknown the
    question is not asked.
    """
    root = repo.get("root")
    if not isinstance(root, dict):
        return False
    for entry in root.get("entries") or []:
        name = str(entry.get("name") or "")
        if str(entry.get("type") or "") == "tree" or not TEXT_ONLY_RE.search(name):
            return False
        if POC_RE.search(normalise_identity(name)) or CODE_FILE_RE.search(name):
            return False
    text = readme or ""
    return not (len(text) >= 1000 or PAYLOAD_RE.search(text) or COMMAND_RE.search(text))


def truncated_ids(cve_ids: Collection[str]) -> set[str]:
    """Identifiers that a longer identifier from the same year extends."""
    numbers: dict[str, set[str]] = defaultdict(set)
    for cve_id in cve_ids:
        _, year, number = cve_id.split("-")
        numbers[year].add(number)
    truncated = set()
    for year, values in numbers.items():
        ordered = sorted(values)
        truncated.update(f"CVE-{year}-{number}" for number, next_number in zip(ordered, ordered[1:])
                         if next_number.startswith(number))
    return truncated


README_CODE_RE = re.compile(
    r"(?P<fence>```|~~~)[^\n]*\n(?P<code>.*?)(?P=fence)|"
    r"<pre><code[^>]*>(?P<html>.*?)</code></pre>", re.S | re.I,
)


def readme_cve_context(readme: str, cve_id: str) -> str:
    """Mask lookup arguments while preserving captions and source positions."""
    argument = re.compile(rf"(?<![\w-]){re.escape(cve_id)}(?![\w-]|\.\w)", re.I)

    def mask_code(code: str) -> str:
        lines = []
        for line in code.split("\n"):
            if not re.match(r"\s*(?:#|//|/\*|\*|<!--)", line):
                parts = re.split(r"(\s+(?:#|//)\s+)", line, maxsplit=1)
                parts[0] = argument.sub(lambda match: " " * len(match.group()), parts[0])
                line = "".join(parts)
            lines.append(line)
        return "\n".join(lines)

    def mask_block(block: re.Match) -> str:
        group = "code" if block.group("code") is not None else "html"
        start, end = block.start(group) - block.start(), block.end(group) - block.start()
        return block.group()[:start] + mask_code(block.group(group)) + block.group()[end:]

    context = README_CODE_RE.sub(mask_block, readme)
    context = re.sub(r"(?<!`)`(?!`)([^`\n]+)`(?!`)",
                     lambda match: match.group() if match.group(1).strip().upper() == cve_id
                     else "`" + mask_code(match.group(1)) + "`", context)
    if isinstance(readme, RecoveredReadmeText):
        excluded = readme_cve_context(readme.exclusion_text, cve_id)
        if len(context) != len(excluded):
            raise RuntimeError("README masking changed recovered source positions")
        return RecoveredReadmeText(context, excluded, readme.markers)
    return context


def readme_poc_spans(readme: str) -> list[tuple[int, int]]:
    views = (readme, readme.exclusion_text) if isinstance(readme, RecoveredReadmeText) else (readme,)
    absent: list[tuple[int, int]] = []
    for view in views:
        for start in re.finditer(r"\b(?:no|not|without|never)\b", view, re.IGNORECASE):
            match = POC_ABSENCE_RE.match(view, start.start())
            if match:
                absent.append(match.span())
    absent.sort()
    merged: list[tuple[int, int]] = []
    for start, end in absent:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    absent_ends = [end for _, end in merged]
    positive = []
    for match in POC_RE.finditer(readme):
        index = bisect_right(absent_ends, match.start())
        if index == len(merged) or merged[index][0] >= match.end():
            positive.append(match.span())
    return positive


def readme_context_checker(readme: str, cve_id: str, full_name: str = "", *,
                           masked: bool = False) -> Callable[[tuple[int, int] | None], bool]:
    if not masked:
        readme = readme_cve_context(readme, cve_id)
    year, number = cve_id.split("-")[1:]
    pattern = re.compile(rf"\bCVE[-_ ]{re.escape(year)}[-_ ]{re.escape(number)}\b", re.IGNORECASE)
    cve_matches = []
    for match in pattern.finditer(readme):
        line_start = readme.rfind("\n", 0, match.start()) + 1
        line_end = readme.find("\n", match.end())
        line = readme[line_start : line_end if line_end >= 0 else len(readme)]
        linked_repos = {
            github_repo_from_url(url).lower()
            for url in re.findall(r"https://github\.com/[^\s)>]+", line, re.IGNORECASE)
        }
        linked_repos.discard("")
        if not linked_repos or full_name.lower() in linked_repos:
            cve_matches.append(match)
    cve_starts = [match.start() for match in cve_matches]
    positive = readme_poc_spans(readme) if cve_matches else []
    positive_starts = [start for start, _ in positive]

    def has_context(region: tuple[int, int] | None = None) -> bool:
        index = bisect_left(cve_starts, region[0]) if region else 0
        while index < len(cve_matches):
            match = cve_matches[index]
            index += 1
            if region is not None and match.start() >= region[1]:
                break
            if region is not None and match.end() > region[1]:
                continue
            start = max(0, match.start() - 350)
            end = min(len(readme), match.end() + 350)
            if region is not None:
                start = max(start, region[0])
                end = min(end, region[1])
            poc_index = bisect_left(positive_starts, start)
            if poc_index < len(positive) and positive[poc_index][1] <= end:
                return True
        return False

    return has_context


def readme_has_poc_context(readme: str, cve_id: str, full_name: str = "", *,
                           masked: bool = False, region: tuple[int, int] | None = None) -> bool:
    return readme_context_checker(readme, cve_id, full_name, masked=masked)(region)


def readme_disclaims_exploit(readme: str, cve_id: str) -> bool:
    original = readme
    if isinstance(readme, RecoveredReadmeText):
        readme = readme.exclusion_text
    if re.search(r"\bsimulation only\b.{0,80}\b(?:bundled|local)\s+mock\s+server\b",
                 readme[:600], re.I | re.S):
        return True
    year, number = cve_id.split("-")[1:]
    separator = r"[-_\s\u2010-\u2015]"
    identifier = rf"CVE{separator}+{year}{separator}+{number}\b"
    denial = re.compile(rf"\b(?:does|do)\s+not\s+exploit\s+(?P<id>{identifier})", re.IGNORECASE)
    intact = re.compile(rf"\b{identifier}", re.IGNORECASE)
    for match in denial.finditer(readme):
        exact = intact.match(original, match.start("id"))
        if exact is None or exact.end() != match.end("id"):
            continue
        context = readme[max(0, match.start() - 240):match.end() + 240]
        if re.search(r"\b(?:dummy|harmless|non[- ]exploit|simulat(?:e|ed|ion))\b", context, re.I):
            return True
    return False


def readme_block_has_damage(readme: str, block: re.Match[str]) -> bool:
    return (isinstance(readme, RecoveredReadmeText)
            and any(marker in block.group() for marker in readme.markers))


def readme_root_run_lines(repo: dict[str, Any], readme: str) -> list[str]:
    code_names = [name for name in root_entry_names(repo) if CODE_FILE_RE.search(name)]
    if not code_names:
        return []
    result: list[str] = []
    for block in README_CODE_RE.finditer(readme):
        if readme_block_has_damage(readme, block):
            continue
        code = block.group("code") or block.group("html") or ""
        for line in code.splitlines():
            if not RUNNER_RE.search(line):
                continue
            if any(re.search(rf"(?<!\w){re.escape(name)}(?!\w)", line, re.IGNORECASE)
                   for name in code_names):
                result.append(line)
    return result


def readme_has_poc_snippet(readme: str, cve_id: str, full_name: str) -> bool:
    """A request or source snippet, rather than a command for an absent tool."""
    context_text = readme_cve_context(readme, cve_id)
    context_checker = None
    for block in README_CODE_RE.finditer(readme):
        if readme_block_has_damage(readme, block):
            continue
        code = block.group("code") or block.group("html") or ""
        if not re.search(
            r"(?m)^\s*(?:#include\s*[<\"]|(?:from\s+\S+\s+)?import\s+\S+|"
            r"(?:def|function)\s+\w+|<\?php|<script\b|"
            r"(?:GET|POST|PUT|PATCH|DELETE)\s+/\S*\s+HTTP/|curl\b[^\n]*(?:--data\b|\s-d\s|\s-X\s))", code,
        ):
            continue
        local_calls = {
            name.lower() for name in re.findall(
                r"(?m)^\s*(?:def|function)\s+(\w+)\s*\(", code,
            )
        }
        lines = [line.strip() for line in code.splitlines()]
        actions = []
        for line in lines:
            if not line or line.startswith(("#", "//")):
                continue
            if re.match(r"^(?:from\s+\S+\s+import\b|import\b|class\s+\w+\b|pass\b)", line):
                continue
            if re.match(r"^def\s+\w+\s*\(", line):
                line = line.partition(":")[2].strip()
            elif re.match(r"^function\s+\w+\s*\(", line):
                line = line.partition("{")[2].strip(" }; ")
            if not line:
                continue
            if re.match(r"^(?:(?:const|let|var)\s+)?\w+\s*=\s*[^()]+;?$", line):
                continue
            if re.match(r"^(?:int|void|char|long|unsigned|bool|size_t)\s+\w+\s*\([^)]*\)\s*[;{]?\s*$", line):
                continue
            if line in {"{", "}", ";", "<?php", "</script>", "pass"}:
                continue
            # Raising a placeholder exception does not execute a vulnerability
            # trigger. Calls nested in print/log are filtered independently.
            if re.match(r"^raise\b", line, re.I) or LOCAL_DIAGNOSTIC_RE.search(line):
                continue
            if re.search(r"^(?:(?:GET|POST|PUT|PATCH|DELETE)\s+/\S*\s+HTTP/|curl\b[^\n]*(?:--data\b|\s-d\s|\s-X\s))", line):
                actions.append(line)
                continue
            calls = re.findall(r"(?<!\w)((?:\w+\.)*\w+)\s*\(", line)
            empty_calls = {
                call.lower() for call in re.findall(
                    r"(?<!\w)((?:\w+\.)*\w+)\s*\(\s*\)", line,
                )
            }
            if any(
                call.lower() not in {"print", "log", "main", "json.dumps", "json.loads", "math.sqrt"} | local_calls
                and not call.lower().endswith(("error", "exception"))
                and call.lower() not in empty_calls
                and (re.search(
                    r"(?:^|\.)(?:post|put|patch|delete|request|urlopen|send|sendall|"
                    r"connect|connect_ex|sendto|recvfrom|"
                    r"exec|execute|exploit|system|popen|decompress|unserialize|eval|alert|"
                    r"strcpy|strcat|memcpy|add_media_files|write)\Z|"
                    r"^(?:requests|httpx|urllib3|session|client)\.get\Z|"
                    r"^subprocess\.(?:run|call|check_call|check_output)\Z|"
                    r"^(?:yaml|pickle)\.loads?\Z",
                    call, re.I,
                ) or (
                    re.fullmatch(r"(?:parse|vulnerable)", call, re.I)
                    and re.search(r"\b(?:crafted|malicious|payload)\b", line, re.I)
                ))
                for call in calls
            ):
                actions.append(line)
        if not actions:
            continue
        region = (max(0, block.start() - 350), min(len(context_text), block.end() + 350))
        if context_checker is None:
            context_checker = readme_context_checker(context_text, cve_id, full_name, masked=True)
        if context_checker(region):
            return True
    return False


def description_candidate_plausible(repo: dict[str, Any], cve_id: str) -> bool:
    """Keep source-shaped generic repos for review, not bare CVE mentions."""
    name = str(repo.get("nameWithOwner") or "")
    if cve_id in source_artifacts.reviewed_cves(name):
        return True
    year, number = cve_id.split("-")[1:]
    exact = re.compile(rf"\bCVE[-_ ]{re.escape(year)}[-_ ]{re.escape(number)}\b", re.I)
    entries = ((repo.get("root") or {}).get("entries") or [])
    if any(exact.search(str(entry.get("name") or ""))
           and not NON_POC_RE.search(normalise_identity(str(entry.get("name") or "")))
           and (entry.get("type") == "tree" or CODE_FILE_RE.search(str(entry.get("name") or "")))
           for entry in entries):
        return True
    readme = readme_text(repo)
    cve_matches = list(exact.finditer(readme))
    cve_starts = [match.start() for match in cve_matches]
    positive = readme_poc_spans(readme)
    positive_starts = [start for start, _ in positive]
    for block in README_CODE_RE.finditer(readme):
        if readme_block_has_damage(readme, block):
            continue
        code = block.group("code") or block.group("html") or ""
        start, end = max(0, block.start() - 500), min(len(readme), block.end() + 200)
        cve_index = bisect_left(cve_starts, start)
        poc_index = bisect_left(positive_starts, start)
        if (cve_index < len(cve_matches) and cve_matches[cve_index].end() <= end
                and poc_index < len(positive) and positive[poc_index][1] <= end
                and (re.search(r"(?m)^\s*(?:GET|POST|PUT|PATCH|DELETE)\s+/\S*\s+HTTP/", code)
                     or re.search(r"\bcurl\b[^\n]*(?:--data\b|\s-d\s|\s-X\s+(?:POST|PUT))", code)
                     or re.search(r"\brequests\.post\s*\(|\.sendall\s*\(", code)
                     or ("SITE CPFR " in code and "SITE CPTO " in code)
                     or ("splice(" in code and "write(" in code))):
            return True
    if not any(entry.get("type") == "tree" and str(entry.get("name") or "").lower()
               in {"src", "source", "examples", "exploit", "exploits", "poc", "payloads"}
               for entry in entries):
        return False
    for block in README_CODE_RE.finditer(readme):
        if readme_block_has_damage(readme, block):
            continue
        code = block.group("code") or block.group("html") or ""
        start, end = max(0, block.start() - 500), min(len(readme), block.end() + 200)
        cve_index = bisect_left(cve_starts, start)
        if (cve_index < len(cve_matches) and cve_matches[cve_index].end() <= end
                and re.search(r"\bexploit\b", code, re.I)
                and re.search(r"https?://\S+", code)
                and re.search(r"--(?:mode\s+(?:exec|shell)|cmd|command|exec|shell)\b", code, re.I)):
            return True
    return False


README_SOURCE_PATH_RE = re.compile(
    r"(?<![\w./])(?:[\w.-]+/)+[\w.-]+\.(?:c|cc|cpp|cs|go|java|js|mjs|nse|php|pl|ps1|py|rb|rs|sh|ts)\b",
    re.IGNORECASE,
)


def readme_source_path_cves(repo: dict[str, Any]) -> set[str]:
    """CVE IDs in source paths the README points to inside this repository."""
    roots = {str(entry.get("name") or "") for entry in ((repo.get("root") or {}).get("entries") or [])
             if entry.get("type") == "tree"}
    return {
        cve for field in README_PATHS
        for value in [repo.get(field)]
        if isinstance(value, dict) and value.get("isBinary") is not True
        and isinstance(value.get("text"), str)
        for token in re.finditer(r"\S+", value["text"])
        for markers in [value.get("_invalid_utf8_markers")
                        or getattr(value["text"], "markers", ())]
        if not any(marker in token.group() for marker in markers)
        for match in README_SOURCE_PATH_RE.finditer(token.group())
        for path in [match.group()]
        if path.split("/", 1)[0] in roots and source_artifacts.valid_path(path)
        for cve in extract_cves(normalise_identity(path))
    }


def readme_nested_source_cves(
    repo: dict[str, Any], headers: dict[str, str], *, deadline: float | None = None,
    allowed_cves: set[str] | None = None,
    progress: dict[str, Any] | None = None,
    keep_progress: bool = False,
) -> set[str]:
    """Check CVE-named root directories at one pinned repository revision."""
    name = str(repo.get("nameWithOwner") or "")
    readme_ids = extract_cves(readme_text(repo))
    if allowed_cves is not None:
        readme_ids &= allowed_cves
    directories = {
        str(entry.get("name")): extract_cves(normalise_identity(str(entry.get("name")))) & readme_ids
        for entry in ((repo.get("root") or {}).get("entries") or [])
        if entry.get("type") == "tree"
        and extract_cves(normalise_identity(str(entry.get("name") or ""))) & readme_ids
    }
    if not directories:
        return set()
    revision = source_artifacts.repository_revision(repo)
    if not source_artifacts.valid_revision(revision):
        commit = http_json(f"https://api.github.com/repos/{quote(name, safe='/')}/commits/HEAD",
                           headers=headers, deadline=deadline)
        revision = str(commit.get("sha") or "") if isinstance(commit, dict) else ""
        if not source_artifacts.valid_revision(revision):
            raise RuntimeError(f"GitHub repository HEAD is unavailable for {name}")
        repo["revision"] = revision
    base = f"https://api.github.com/repos/{quote(name, safe='/')}/git/trees/"

    def budget_expired(_signum: int, _frame: Any) -> None:
        raise ReadmeBudgetExhausted("README repository evidence time budget reached")

    def tree(oid: str, *, recursive: bool) -> dict[str, Any]:
        url = base + oid + ("?recursive=1" if recursive else "")
        remaining = deadline - time.monotonic() if deadline is not None else None
        if remaining is not None and remaining <= 0:
            raise ReadmeBudgetExhausted("README repository evidence time budget reached")
        previous = None
        try:
            if remaining is not None:
                # The process timer also covers a stalled response header.
                if signal.getitimer(signal.ITIMER_REAL)[0]:
                    raise RuntimeError("README tree scan found an active process timer")
                previous = signal.getsignal(signal.SIGALRM)
                signal.signal(signal.SIGALRM, budget_expired)
                signal.setitimer(signal.ITIMER_REAL, remaining)
            payload = http_json(url, headers=headers,
                                timeout=min(45, remaining) if remaining is not None else 45,
                                deadline=deadline)
        finally:
            if previous is not None:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, previous)
        if (not isinstance(payload, dict) or not isinstance(payload.get("truncated"), bool)
                or not isinstance(payload.get("tree"), list)):
            raise RuntimeError(f"GitHub tree response is incomplete for {name}")
        if not payload["truncated"]:
            seen = set()
            for entry in payload["tree"]:
                if (not isinstance(entry, dict) or not isinstance(entry.get("path"), str)
                        or not source_artifacts.valid_path(entry["path"])
                        or not recursive and "/" in entry["path"]
                        or not isinstance(entry.get("type"), str)
                        or entry["type"] not in {"blob", "tree", "commit"}
                        or entry["path"] in seen
                        or entry["type"] == "tree" and (not isinstance(entry.get("sha"), str)
                            or not source_artifacts.valid_revision(entry["sha"]))):
                    raise RuntimeError(f"GitHub tree contains invalid entries for {name}")
                seen.add(entry["path"])
        return payload

    cached = progress.get(name.lower()) if progress is not None else None
    whole = {"truncated": True} if isinstance(cached, dict) and cached.get("revision") == revision \
        else tree(revision, recursive=True)

    def relevant_roots(listing: dict[str, Any]) -> set[str]:
        return {entry["path"] for entry in listing["tree"]
                if entry["type"] == "tree" and "/" not in entry["path"]
                and extract_cves(normalise_identity(entry["path"])) & readme_ids}

    if not whole["truncated"]:
        if directories.keys() != relevant_roots(whole):
            raise RuntimeError(f"GitHub root tree disagrees with README hydration for {name}")
        found = {
            cve for entry in whole["tree"] if entry["type"] == "blob" and CODE_FILE_RE.search(entry["path"])
            for cve in directories.get(entry["path"].split("/", 1)[0], set())
        }
        if progress is not None:
            if keep_progress:
                source_dirs = {entry["path"].split("/", 1)[0] for entry in whole["tree"]
                               if entry["type"] == "blob" and CODE_FILE_RE.search(entry["path"])}
                progress[name.lower()] = {"revision": revision, "trees": {
                    entry["sha"]: entry["path"] in source_dirs
                    for entry in whole["tree"] if entry["type"] == "tree" and entry["path"] in directories}}
            else:
                progress.pop(name.lower(), None)
        return found

    record = None
    if progress is not None:
        record = progress.get(name.lower())
        if not isinstance(record, dict) or record.get("revision") != revision:
            record = {"revision": revision, "trees": {}}
            progress[name.lower()] = record
    root = tree(revision, recursive=False)
    if root["truncated"]:
        raise RuntimeError(f"GitHub root tree is incomplete for {name}")
    if directories.keys() != relevant_roots(root):
        raise RuntimeError(f"GitHub root tree disagrees with README hydration for {name}")
    entries = {entry["path"]: entry for entry in root["tree"]}

    def has_source(oid: str) -> bool:
        if record is not None and oid in record["trees"]:
            return record["trees"][oid]
        active = record.get("active") if record is not None else None
        if not active or active["root"] != oid:
            listing = tree(oid, recursive=True)
            if not listing["truncated"]:
                found = any(entry["type"] == "blob" and CODE_FILE_RE.search(entry["path"])
                            for entry in listing["tree"])
                if record is not None:
                    record["trees"][oid] = found
                    record.pop("active", None)
                return found
            active = {"root": oid, "pending": [oid], "visited": []}
            if record is not None:
                record["active"] = active
        pending = active["pending"]
        visited = set(active["visited"])
        while pending:
            current = pending[-1]
            if current in visited:
                pending.pop()
                continue
            listing = tree(current, recursive=False)
            if listing["truncated"]:
                raise RuntimeError(f"GitHub directory tree is incomplete for {name}")
            if any(entry["type"] == "blob" and CODE_FILE_RE.search(entry["path"])
                   for entry in listing["tree"]):
                if record is not None:
                    record["trees"][oid] = True
                    record.pop("active", None)
                return True
            pending.pop()
            visited.add(current)
            active["visited"].append(current)
            pending.extend(entry["sha"] for entry in listing["tree"]
                           if entry["type"] == "tree" and entry["sha"] not in visited)
        if record is not None:
            record["trees"][oid] = False
            record.pop("active", None)
        return False

    found = set()
    for path, cves in sorted(directories.items()):
        entry = entries.get(path)
        if not entry or entry["type"] != "tree":
            raise RuntimeError(f"GitHub root tree disagrees with README hydration for {name}")
        if has_source(entry["sha"]):
            found.update(cves)
    if progress is not None and not keep_progress:
        progress.pop(name.lower(), None)
    return found


def readme_old_cve_candidates(repo: dict[str, Any], newest_old_year: int) -> set[str]:
    """Limit a broad README search to old IDs with local PoC-shaped evidence."""
    readme = readme_text(repo)
    name = str(repo.get("nameWithOwner") or "")
    ids = {cve for cve in extract_cves(readme) if int(cve.split("-")[1]) <= newest_old_year}
    if not ids:
        return set()
    metadata_only_dirs = set(repo.get("_readme_cve_dirs", set())) - set(repo.get("_readme_nested_source_cves", set()))
    reviewed = source_artifacts.reviewed_cves(name)
    has_inline_code = bool(README_CODE_RE.search(readme))
    ids = {cve for cve in ids if cve not in metadata_only_dirs
           or cve in reviewed or has_inline_code and readme_has_poc_snippet(readme, cve, name)}
    source_paths = readme_source_path_cves(repo)
    root_ids = extract_cves(normalise_identity(" ".join(root_entry_names(repo))))
    if len(ids) > 5:
        # Collections can mention thousands of CVEs. Only inspect IDs with
        # an exact local source path, root artifact, or PoC code block.
        positive = readme_poc_spans(readme)
        positive_starts = [start for start, _ in positive]
        snippets = set()
        for block in README_CODE_RE.finditer(readme):
            if readme_block_has_damage(readme, block):
                continue
            start = max(0, block.start() - 350)
            end = min(len(readme), block.end() + 350)
            index = bisect_left(positive_starts, start)
            if index < len(positive) and positive[index][1] <= end:
                snippets.update(extract_cves(readme[start:end]))
        ids &= source_paths | root_ids | snippets | source_artifacts.reviewed_cves(name)
    return {cve for cve in ids if (
        cve in source_paths and readme_has_poc_context(readme, cve, name)
        or description_candidate_plausible(repo, cve)
        or readme_has_poc_context(readme, cve, name)
        and (root_has_cve_artifact(repo, cve) or readme_has_poc_snippet(readme, cve, name))
    )}


def repository_is_nonpublic(repo: dict[str, Any]) -> bool:
    return (repo.get("isPrivate") is True or repo.get("private") is True
            or str(repo.get("visibility") or "").lower() in {"private", "internal"})


def qualifying_repo_cves(
    repo: dict[str, Any],
    year: int,
    blacklist: Collection[str],
) -> set[str]:
    full_name = str(repo.get("nameWithOwner") or "")
    if not full_name or repo.get("isFork") or repository_is_nonpublic(repo):
        return set()
    owner, repo_name = full_name.lower().split("/", 1)
    if owner == repo_name or repo_name.endswith(".github.io"):
        return set()
    if is_blacklisted_repo(full_name, blacklist):
        return set()

    description = str(repo.get("description") or "")
    topics = " ".join(topic_names(repo))
    readme = readme_text(repo)
    reviewed = {item.cve for item in source_artifacts.reviewed_artifacts(repo)
                if int(item.cve.split("-")[1]) == year}
    if repo_is_bare(repo, readme):
        return reviewed
    all_name_cves = extract_cves(full_name) | extract_cves(normalise_identity(full_name))
    all_identity_cves = (
        all_name_cves
        | extract_cves(description)
        | extract_cves(topics)
    )
    # Underscores are word characters, so a raw name like CVE-A_CVE-B matches
    # neither identifier; read the separator-normalised form as well.
    name_cves = extract_cves(full_name, year) | extract_cves(normalise_identity(full_name), year)
    description_cves = extract_cves(description, year)
    topic_cves = extract_cves(topics, year)
    readme_cves = extract_cves(readme, year)
    # A caption or description that drops a digit, "CVE-2023-3883" written for
    # CVE-2023-38831, still parses as a valid identifier and would otherwise
    # enrol the repository against whatever unrelated advisory owns it. Trust
    # the repository name, which may deliberately carry both identifiers.
    truncated = truncated_ids(name_cves | description_cves | topic_cves | readme_cves) - name_cves
    description_cves -= truncated
    topic_cves -= truncated
    readme_cves -= truncated
    identity_cves = name_cves | description_cves | topic_cves
    identity_text = normalise_identity(f"{repo_name} {description}")
    identity_has_poc = bool(POC_RE.search(identity_text))
    identity_has_explicit_poc = (
        not NON_ACTIONABLE_POC_RE.search(identity_text)
        and any(match.group().lower() not in {"exploitation", "payload"}
                for match in POC_RE.finditer(identity_text))
    )
    metadata_has_poc = identity_has_poc or bool(POC_RE.search(topics))
    has_code = root_has_code(repo)
    # A help or version command proves only that the utility has a CLI, not
    # that the repository runs a CVE-specific reproduction.
    run_lines = [line for line in readme_root_run_lines(repo, readme)
                 if not re.search(r"(?:^|\s)(?:--help|--version)(?:\s|$)", line, re.I)]
    code_names = [name for name in root_entry_names(repo) if CODE_FILE_RE.search(name)]
    code_name_re = re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, code_names)) + r")(?!\w)", re.I)
    active_run = any(ACTIVE_RUN_RE.search(code_name_re.sub("", line)) for line in run_lines)
    # ASP.NET Framework names the affected product. Ignore that soft label only
    # when a CVE-named repository invokes its own root code with an active mode.
    purpose_text = (re.sub(r"\b(?:asp\s*\.\s*)?net\s+framework\b", "dotnet", identity_text, flags=re.I)
                    if name_cves and active_run else identity_text)
    identity_is_non_poc = bool(
        NON_POC_RE.search(purpose_text) or NON_ACTIONABLE_POC_RE.search(identity_text)
    )
    contextual_words = {match.group().lower() for match in NON_POC_RE.finditer(purpose_text)}
    explicit_code = [name for name in root_entry_names(repo) if CODE_FILE_RE.search(name)]
    poc_containers = [str(entry.get("name") or "") for entry in ((repo.get("root") or {}).get("entries") or [])
                      if entry.get("type") == "tree" or str(entry.get("name") or "").lower().endswith(".html")]
    has_poc_container = any(
        POC_RE.search(normalise_identity(name))
        and not NON_POC_RE.search(normalise_identity(name)) for name in poc_containers)
    explicit_poc_cves = (
        set(name_cves)
        if name_cves and (has_code or has_poc_container) and identity_has_explicit_poc
        and ("toolkit" not in contextual_words or run_lines
             or any(root_has_poc_artifact(repo, cve) for cve in name_cves))
        else set()
    )
    # These words occur in real PoC descriptions too. Override them only when
    # the README invokes code that is present in the repository root.
    soft_context_only = bool(contextual_words) and contextual_words <= {"framework", "patched", "toolkit"}
    mixed_purpose = bool(MIXED_PURPOSE_POC_RE.search(identity_text))
    if has_code and run_lines and (soft_context_only or mixed_purpose or active_run):
        for cve_id in identity_cves:
            readme_context = readme_has_poc_context(readme, cve_id, full_name)
            if soft_context_only and (identity_has_explicit_poc or readme_context):
                explicit_poc_cves.add(cve_id)
            elif (mixed_purpose or active_run) and readme_context:
                explicit_poc_cves.add(cve_id)
    artifact_context = {
        cve for cve in identity_cves | readme_cves
        if (contextual_words <= {"analysis", "lab", "hunting", "triage"}
            or cve in name_cves and not NON_POC_RE.search(normalise_identity(repo_name))
            and any(POC_RE.search(normalise_identity(name)) and not NON_POC_RE.search(normalise_identity(name))
                    for name in explicit_code))
        and has_code
        and (root_has_poc_artifact(repo, cve)
             or contextual_words <= {"triage"} and cve in name_cves)
        and readme_has_poc_context(readme, cve, full_name)
    }
    if identity_is_non_poc and not explicit_poc_cves and not artifact_context:
        return reviewed
    if len(extract_cves(readme)) > 5 and not all_identity_cves:
        # A multi-year catalogue is still a collection when it mentions only
        # one CVE from the requested year. Keep only explicit root code files;
        # collection directories are imported through their path-level source.
        named_code = " ".join(name for name in root_entry_names(repo) if CODE_FILE_RE.search(name))
        readme_cves &= extract_cves(named_code, year)
    accepted: set[str] = set(reviewed)
    for cve_id in name_cves:
        has_context = readme_has_poc_context(readme, cve_id, full_name)
        has_artifact = root_has_poc_artifact(repo, cve_id)
        has_content = bool(readme.strip()) or has_artifact or has_code
        if (
            (not identity_is_non_poc or has_artifact or has_code)
            and (metadata_has_poc or has_context or has_artifact
                 or (not identity_is_non_poc and active_run))
            and has_content
        ):
            accepted.add(cve_id)
    for cve_id in description_cves | topic_cves:
        has_context = readme_has_poc_context(readme, cve_id, full_name)
        has_cve_artifact = root_has_cve_artifact(repo, cve_id)
        if all_name_cves and cve_id not in all_name_cves and not has_cve_artifact:
            continue
        if (
            (not identity_is_non_poc or cve_id in name_cves or cve_id in artifact_context
             or cve_id in explicit_poc_cves)
            and (metadata_has_poc or has_context)
            and (has_context or has_cve_artifact or has_code)
        ):
            accepted.add(cve_id)
    for cve_id in readme_cves:
        has_artifact = root_has_poc_artifact(repo, cve_id)
        has_cve_artifact = root_has_cve_artifact(repo, cve_id)
        if all_name_cves and cve_id not in all_name_cves and not has_cve_artifact:
            continue
        if all_identity_cves and cve_id not in all_identity_cves and not has_cve_artifact:
            continue
        if identity_cves and cve_id not in identity_cves and not has_artifact:
            continue
        if (
            readme_has_poc_context(readme, cve_id, full_name)
            and (has_artifact or readme_has_poc_snippet(readme, cve_id, full_name)
                 or (identity_has_poc and cve_id in identity_cves))
        ):
            accepted.add(cve_id)
    if identity_is_non_poc:
        accepted &= explicit_poc_cves | artifact_context | reviewed
    accepted = {cve for cve in accepted if cve in reviewed or not readme_disclaims_exploit(readme, cve)}
    return accepted - source_artifacts.excluded_cves(full_name, source_artifacts.repository_revision(repo))


def http_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: dict[str, Any] | None = None,
    timeout: float = 45,
    deadline: float | None = None,
    allow_not_found: bool = False,
    should_stop: Callable[[], bool] | None = None,
) -> Any:
    options = {"headers": headers, "data": data, "timeout": timeout,
               "deadline": deadline, "allow_not_found": allow_not_found,
               "should_stop": should_stop}
    if deadline is None:
        return _http_json(url, **options)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ReadmeBudgetExhausted("README request time budget reached")
    if threading.current_thread() is not threading.main_thread():
        result: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

        def request_worker() -> None:
            try:
                result.put((True, _http_json(url, **options)))
            except Exception as exc:
                result.put((False, exc))

        threading.Thread(target=request_worker, daemon=True).start()
        try:
            success, value = result.get(timeout=remaining)
        except queue.Empty as exc:
            raise ReadmeBudgetExhausted("README request time budget reached") from exc
        if success:
            return value
        raise value

    def budget_expired(_signum: int, _frame: Any) -> None:
        raise ReadmeBudgetExhausted("README request time budget reached")

    previous = None
    try:
        if not signal.getitimer(signal.ITIMER_REAL)[0]:
            previous = signal.getsignal(signal.SIGALRM)
            signal.signal(signal.SIGALRM, budget_expired)
            signal.setitimer(signal.ITIMER_REAL, remaining)
        return _http_json(url, **options)
    finally:
        if previous is not None:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)


def _http_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: dict[str, Any] | None = None,
    timeout: float = 45,
    deadline: float | None = None,
    allow_not_found: bool = False,
    should_stop: Callable[[], bool] | None = None,
) -> Any:
    request_headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    request_headers.update(headers or {})
    body = None
    method = "GET"
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
        method = "POST"

    for attempt in range(3):
        if should_stop is not None and should_stop():
            raise GitHubRateLimitError("GitHub requests stopped for this run")
        remaining = deadline - time.monotonic() if deadline is not None else None
        if remaining is not None and remaining <= 0:
            raise ReadmeBudgetExhausted("README request time budget reached")
        req = request.Request(url, data=body, headers=request_headers, method=method)
        try:
            with request.urlopen(req, timeout=min(timeout, remaining) if remaining is not None else timeout) as response:
                chunks = []
                while True:
                    if deadline is not None and time.monotonic() >= deadline:
                        raise ReadmeBudgetExhausted("README response time budget reached")
                    chunk = response.read1(65536) if hasattr(response, "read1") else response.read(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                return json.loads(b"".join(chunks).decode("utf-8-sig"))
        except error.HTTPError as exc:
            if allow_not_found and exc.code == 404:
                return None
            if exc.code not in {500, 502, 503, 504} or attempt == 2:
                raise
        except (
            error.URLError,
            TimeoutError,
            json.JSONDecodeError,
            UnicodeDecodeError,
            http.client.HTTPException,
            ConnectionError,
        ) as exc:
            timed_out = isinstance(exc, TimeoutError) or (
                isinstance(exc, error.URLError) and isinstance(exc.reason, TimeoutError))
            if deadline is not None and remaining is not None and remaining <= timeout and timed_out:
                raise ReadmeBudgetExhausted("README request time budget reached") from exc
            if attempt == 2:
                if isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError)):
                    raise RuntimeError(f"Invalid JSON response from {url}") from exc
                if isinstance(exc, ConnectionError):
                    raise RuntimeError(f"Connection failed for {url}: {exc}") from exc
                raise
        if should_stop is not None and should_stop():
            raise GitHubRateLimitError("GitHub requests stopped for this run")
        time.sleep(min(2 ** attempt, max(0, deadline - time.monotonic()))
                   if deadline is not None else 2 ** attempt)
    raise RuntimeError(f"Unable to fetch {url}")


def github_repository_data(payload: dict[str, Any], aliases: Collection[str],
                           *, allow_partial: bool = False) -> Any:
    if not isinstance(payload, dict):
        raise RuntimeError("GitHub repository lookup returned incomplete response data")
    data = payload.get("data")
    rate = data.get("rateLimit") if isinstance(data, dict) else None
    if isinstance(rate, dict) and type(rate.get("remaining")) is int and rate["remaining"] < 5:
        raise GitHubRateLimitError(f"GitHub GraphQL quota is nearly exhausted; resets at {rate.get('resetAt')}")
    problems = payload.get("errors") or []
    if not isinstance(problems, list):
        raise RuntimeError("GitHub repository lookup returned incomplete response data")
    for problem in problems:
        if not isinstance(problem, dict):
            continue
        if problem.get("type") == "RATE_LIMITED":
            raise GitHubRateLimitError(str(problem.get("message") or "GitHub rate limit reached"))
        if (problem.get("type") in {"FORBIDDEN", "UNAUTHORIZED"}
                and (not isinstance(problem.get("path"), list)
                     or not problem["path"] or problem["path"][0] == "rateLimit")):
            raise GitHubRequestBlockedError(str(problem.get("message") or "GitHub request forbidden"))
    if any(not isinstance(problem, dict) for problem in problems):
        raise RuntimeError("GitHub repository lookup returned incomplete response data")
    if not isinstance(data, dict):
        raise RuntimeError("GitHub repository lookup returned incomplete response data")
    alias_errors: dict[str, str] = {}
    for error in problems:
        path = error.get("path") or []
        if (
            error.get("type") == "NOT_FOUND"
            and len(path) == 1
            and path[0] in aliases
            and path[0] in data
            and data[path[0]] is None
        ):
            continue
        if allow_partial and isinstance(path, list) and path and path[0] in aliases:
            alias_errors[path[0]] = str(error.get("message") or error)
            continue
        raise RuntimeError(f"GitHub repository lookup failed: {error.get('message') or error}")
    for alias in aliases:
        if alias not in data:
            if not allow_partial:
                raise RuntimeError("GitHub repository lookup returned incomplete response data")
            alias_errors.setdefault(alias, "GitHub repository lookup omitted this alias")
    rate = data.get("rateLimit") or {}
    if int(rate.get("remaining") or 0) < 5:
        raise GitHubRateLimitError(f"GitHub GraphQL quota is nearly exhausted; resets at {rate.get('resetAt')}")
    return (data, alias_errors) if allow_partial else data


class IncompleteSearch(RuntimeError):
    def __init__(self, message: str, count: int = 0) -> None:
        super().__init__(message)
        self.count = count


class GitHubRequestBlockedError(RuntimeError):
    pass


class GitHubRateLimitError(GitHubRequestBlockedError):
    pass


class ReadmeBudgetExhausted(RuntimeError):
    pass


def github_request_blocked(problem: Exception) -> bool:
    return isinstance(problem, GitHubRequestBlockedError) or (
        isinstance(problem, error.HTTPError) and problem.code in {401, 403, 429}
    )


def valid_search_repository(repo: Any, *, require_topics: bool = False) -> bool:
    if not isinstance(repo, dict) or "description" not in repo:
        return False
    name = repo.get("nameWithOwner")
    url = repo.get("url")
    if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+", name)
            or not isinstance(url, str)
            or not (repo["description"] is None or isinstance(repo["description"], str))):
        return False
    if require_topics or "repositoryTopics" in repo:
        topics = repo.get("repositoryTopics")
        if (not isinstance(topics, dict) or not isinstance(topics.get("nodes"), list)
                or any(not isinstance(node, dict) or not isinstance(node.get("topic"), dict)
                       or not isinstance(node["topic"].get("name"), str)
                       or not node["topic"]["name"]
                       or any(ch.isspace() for ch in node["topic"]["name"])
                       for node in topics["nodes"])):
            return False
    try:
        parsed = urlparse(url)
        return (parsed.scheme == "https" and parsed.hostname == "github.com"
                and parsed.username is None and parsed.password is None and parsed.port is None
                and not parsed.params and not parsed.query and not parsed.fragment
                and url.startswith("https://github.com/")
                and url.isascii()
                and url.lower() == f"https://github.com/{name.lower()}")
    except ValueError:
        return False


def search_requires_topics(query_text: str) -> bool:
    return bool(re.search(r"\bin:[^ ]*\btopics\b", query_text))


class GitHubClient:
    def __init__(self, token: str) -> None:
        if not token:
            raise ValueError("GITHUB_TOKEN is required for GitHub PoC discovery")
        self.headers = {"Authorization": f"Bearer {token}"}
        self.rest_queries: set[str] = set()
        self.rest_not_before = 0.0
        self.stopped = False
        self.request_deadline: float | None = None
        self.instability_splits = 0
        self.short_searches: dict[str, tuple[int, set[str]] | None] = {}

    def rest_search_page(self, query_text: str, page: int) -> dict[str, Any]:
        if self.stopped:
            raise GitHubRateLimitError("GitHub requests stopped for this run")
        delay = max(0, self.rest_not_before - time.monotonic())
        if self.request_deadline is not None and time.monotonic() + delay >= self.request_deadline:
            raise ReadmeBudgetExhausted("README search time budget reached")
        time.sleep(delay)
        if self.stopped:
            raise GitHubRateLimitError("GitHub requests stopped for this run")
        self.rest_not_before = time.monotonic() + 2.1
        url = "https://api.github.com/search/repositories?" + urlencode({
            "q": query_text, "per_page": 100, "page": page, "sort": "updated", "order": "desc",
        })
        payload = http_json(url, headers=self.headers, deadline=self.request_deadline,
                            should_stop=lambda: self.stopped)
        if not isinstance(payload, dict):
            raise IncompleteSearch("GitHub REST search returned incomplete response data")
        total, items = payload.get("total_count"), payload.get("items")
        if (not isinstance(payload.get("incomplete_results"), bool) or type(total) is not int or total < 0
                or not isinstance(items, list) or any(not isinstance(row, dict) for row in items)):
            raise IncompleteSearch("GitHub REST search returned incomplete response data")
        if payload["incomplete_results"] or len(items) > min(100, max(0, total - (page - 1) * 100)):
            raise IncompleteSearch("GitHub REST search returned incomplete response data", total)
        needs_topics = search_requires_topics(query_text)
        if any("description" not in row or "full_name" not in row
               or (needs_topics or "topics" in row) and (
                   not isinstance(row.get("topics"), list)
                   or any(not isinstance(topic, str) or not topic
                          or any(ch.isspace() for ch in topic) for topic in row["topics"]))
               for row in items):
            raise IncompleteSearch("GitHub REST search returned incomplete repository data", total)
        nodes = [{
            "nameWithOwner": row["full_name"], "url": row.get("html_url"),
            "description": row.get("description"), "isFork": row.get("fork"),
            "isArchived": row.get("archived"), "isPrivate": row.get("private"),
            "visibility": row.get("visibility"), "pushedAt": row.get("pushed_at"),
            **({"repositoryTopics": {"nodes": [{"topic": {"name": topic}} for topic in row["topics"]]}}
               if "topics" in row else {}),
        } for row in items]
        if any(not valid_search_repository(node, require_topics=needs_topics) for node in nodes):
            raise IncompleteSearch("GitHub REST search returned incomplete repository data", total)
        more = page * 100 < total
        return {"repositoryCount": total, "nodes": nodes,
                "pageInfo": {"hasNextPage": more, "endCursor": f"rest:{page + 1}" if more else None}}

    def search_page(self, query_text: str, cursor: str | None = None) -> dict[str, Any]:
        if self.stopped:
            raise GitHubRateLimitError("GitHub requests stopped for this run")
        if query_text in self.rest_queries:
            return self.rest_search_page(query_text, int(cursor.split(":")[1]) if cursor else 1)
        try:
            payload = http_json(
                GITHUB_GRAPHQL_URL,
                headers=self.headers,
                data={"query": GITHUB_SEARCH_QUERY, "variables": {"query": query_text, "cursor": cursor}},
                deadline=self.request_deadline,
                should_stop=lambda: self.stopped,
            )
        except error.HTTPError as exc:
            if exc.code not in {500, 502, 503, 504}:
                raise
            # GraphQL search can fail repeatedly while REST remains available.
            # Restart this query, never translate a GraphQL cursor into a REST
            # page. Discovery deduplicates already-seen repositories by name.
            print(f"GitHub GraphQL search HTTP {exc.code}; retrying complete query through REST")
            self.rest_queries.add(query_text)
            return self.rest_search_page(query_text, 1)
        if not isinstance(payload, dict):
            self.rest_queries.add(query_text)
            return self.rest_search_page(query_text, 1)
        data = payload.get("data")
        rate = data.get("rateLimit") if isinstance(data, dict) else None
        if isinstance(rate, dict) and type(rate.get("remaining")) is int and rate["remaining"] < 5:
            self.stopped = True
            raise GitHubRateLimitError(f"GitHub GraphQL quota is nearly exhausted; resets at {rate.get('resetAt')}")
        problems = payload.get("errors") or []
        if not isinstance(problems, list):
            self.rest_queries.add(query_text)
            return self.rest_search_page(query_text, 1)
        known_problems = [item for item in problems if isinstance(item, dict)]
        messages = "; ".join(str(item.get("message")) for item in known_problems)
        if any(item.get("type") == "RATE_LIMITED" for item in known_problems):
            self.stopped = True
            raise GitHubRateLimitError(f"GitHub search failed: {messages or 'rate limit reached'}")
        if any(item.get("type") in {"FORBIDDEN", "UNAUTHORIZED"}
               and (not isinstance(item.get("path"), list)
                    or not item["path"] or item["path"][0] != "search")
               for item in known_problems):
            self.stopped = True
            raise GitHubRequestBlockedError(f"GitHub search failed: {messages or 'request forbidden'}")
        if len(known_problems) != len(problems):
            self.rest_queries.add(query_text)
            return self.rest_search_page(query_text, 1)
        if not isinstance(data, dict):
            self.rest_queries.add(query_text)
            return self.rest_search_page(query_text, 1)
        search = data.get("search")
        if problems or not isinstance(search, dict):
            if problems and all(item.get("type") == "INTERNAL"
                    or not item.get("type") and "timeout" in str(item.get("message", "")).lower()
                    or isinstance(item.get("path"), list) and bool(item["path"])
                    and item["path"][0] == "search"
                    for item in problems):
                self.rest_queries.add(query_text)
                return self.rest_search_page(query_text, 1)
            raise RuntimeError(f"GitHub search failed: {messages or 'missing response data'}")
        page = search.get("pageInfo") or {}
        if not isinstance(page, dict):
            self.rest_queries.add(query_text)
            return self.rest_search_page(query_text, 1)
        if isinstance(search.get("nodes"), list) and any(node is None for node in search["nodes"]):
            self.rest_queries.add(query_text)
            return self.rest_search_page(query_text, 1)
        if (
            type(search.get("repositoryCount")) is not int
            or search["repositoryCount"] < 0
            or not isinstance(search.get("nodes"), list)
            or not isinstance(page.get("hasNextPage"), bool)
            or (page["hasNextPage"] and not page.get("endCursor"))
            or any(not valid_search_repository(node, require_topics=search_requires_topics(query_text))
                   for node in search["nodes"])
        ):
            self.rest_queries.add(query_text)
            return self.rest_search_page(query_text, 1)
        rate = data.get("rateLimit") or {}
        if int(rate.get("remaining") or 0) < 5:
            self.stopped = True
            raise GitHubRateLimitError(f"GitHub GraphQL quota is nearly exhausted; resets at {rate.get('resetAt')}")
        return search

    def fetch_blob_text(self, full_name: str, oid: str, *,
                        avoid_chars: Collection[str] = ()) -> tuple[str, tuple[str, str] | None]:
        if not isinstance(oid, str) or not source_artifacts.valid_revision(oid):
            raise RuntimeError(f"GitHub README blob ID is invalid for {full_name}")
        url = f"https://api.github.com/repos/{quote(full_name, safe='/')}/git/blobs/{oid}"
        try:
            payload = http_json(url, headers=self.headers, deadline=self.request_deadline,
                                should_stop=lambda: self.stopped)
        except Exception as problem:
            if github_request_blocked(problem):
                self.stopped = True
            raise
        if (not isinstance(payload, dict) or payload.get("sha") != oid
                or payload.get("encoding") != "base64"
                or type(payload.get("size")) is not int or payload["size"] < 0
                or not isinstance(payload.get("content"), str)):
            raise RuntimeError(f"GitHub README blob response is invalid for {full_name}")
        try:
            encoded = payload["content"].replace("\r", "").replace("\n", "")
            content = base64.b64decode(encoded, validate=True)
            if base64.b64encode(content).decode("ascii") != encoded:
                raise RuntimeError(f"GitHub README blob content is invalid for {full_name}")
            if (len(content) != payload["size"]
                    or source_artifacts.git_blob_oid(content, oid) != oid):
                raise RuntimeError(f"GitHub README blob content does not match {oid} for {full_name}")
            try:
                return content.decode("utf-8"), None
            except UnicodeDecodeError:
                decoded = content.decode("utf-8", errors="surrogateescape")
                invalid = sum("\udc80" <= char <= "\udcff" for char in decoded)
                if ("\x00" in decoded or not any(char.isalnum() for char in decoded)
                        or invalid > max(1, len(decoded) // 100)):
                    raise RuntimeError(f"GitHub README blob content is invalid for {full_name}")
                used = set(decoded) | set(avoid_chars)
                word = next((chr(code) for code in range(0x20000, 0x2a6e0)
                             if chr(code) not in used), None)
                separator = next((chr(code) for code in range(0xe000, 0xf900)
                                  if chr(code) not in used), None)
                if word is None or separator is None:
                    raise RuntimeError(f"GitHub README blob content is invalid for {full_name}")
                cve_starts: set[int] = set()
                cve_ends: set[int] = set()
                for match in CVE_RE.finditer(decoded):
                    if is_valid_cve(f"CVE-{match.group('year')}-{match.group('number')}"):
                        cve_starts.add(match.start())
                        cve_ends.add(match.end())
                def replace_damage(match: re.Match[str]) -> str:
                    before = decoded[match.start() - 1] if match.start() else ""
                    after = decoded[match.end()] if match.end() < len(decoded) else ""
                    before_word = before.isalnum() or before == "_"
                    after_word = after.isalnum() or after == "_"
                    if match.end() in cve_starts and (not before_word or match.start() in cve_ends):
                        return separator
                    return word if before_word or after_word else separator
                recovered = re.sub(r"[\udc80-\udcff]+", replace_damage, decoded)
                print(f"::warning::GitHub README blob for {full_name} contains {invalid} invalid UTF-8 bytes")
                return recovered, (word, separator)
        except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError(f"GitHub README blob content is invalid for {full_name}") from exc

    def recover_readme_blobs(self, full_name: str, repo: dict[str, Any],
                             root_types: dict[str, str] | None = None) -> None:
        used_chars = {
            char for field in README_PATHS for value in [repo.get(field)]
            if isinstance(value, dict) and isinstance(value.get("text"), str)
            for char in value["text"]
        }
        for field, path in README_PATHS.items():
            if root_types is not None and root_types.get(path) != "blob":
                continue
            value = repo.get(field)
            if (isinstance(value, dict) and value.get("__typename") == "Blob"
                    and readme_blob_fields_valid(value) and value["isBinary"] is False
                    and (value["isTruncated"] or value["text"] is None)):
                text, markers = self.fetch_blob_text(full_name, value.get("oid"),
                                                     avoid_chars=used_chars)
                value["text"] = text
                value["isTruncated"] = False
                used_chars.update(text)
                if markers is not None:
                    value["_invalid_utf8_markers"] = markers

    def fetch_readmes(
        self,
        full_names: list[str],
    ) -> tuple[set[str], dict[str, str], dict[str, list[dict[str, str]]],
               dict[str, str | None], dict[str, str]] | tuple[
                   set[str], dict[str, str], dict[str, list[dict[str, str]]],
                   dict[str, str | None], dict[str, str], set[str]]:
        if self.stopped:
            raise GitHubRateLimitError("GitHub requests stopped for this run")
        fields = """
          isPrivate visibility
          defaultBranchRef { target { oid } }
        """ + README_FIELDS + """
          root: object(expression: \"HEAD:\") {
            ... on Tree { entries { name type } }
          }
        """
        aliases: list[str] = []
        names: list[str] = []
        for full_name in full_names:
            if "/" not in full_name:
                continue
            owner, name = full_name.split("/", 1)
            index = len(names)
            aliases.append(
                f"repo{index}: repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) "
                f"{{ {fields} }}"
            )
            names.append(full_name)
        if not aliases:
            return set(), {}, {}, {}, {}
        query_text = "query { " + " ".join(aliases) + " rateLimit { remaining resetAt } }"
        try:
            payload = http_json(GITHUB_GRAPHQL_URL, headers=self.headers,
                                data={"query": query_text}, deadline=self.request_deadline,
                                should_stop=lambda: self.stopped)
            if not isinstance(payload, dict):
                raise RuntimeError("GitHub README lookup returned incomplete response data")
            if (not isinstance(payload.get("errors", []), list)
                    or any(not isinstance(item, dict) for item in payload.get("errors", []))):
                raise RuntimeError("GitHub README lookup returned incomplete response data")
            if any(isinstance(item, dict) and item.get("type") == "RATE_LIMITED"
                   for item in payload.get("errors") or []):
                raise GitHubRateLimitError("GitHub README lookup reached the rate limit")
            for problem in payload.get("errors") or []:
                if (problem.get("type") in {"FORBIDDEN", "UNAUTHORIZED"}
                        and not problem.get("path")):
                    raise GitHubRequestBlockedError(str(problem.get("message") or "GitHub README lookup forbidden"))
            field_errors: dict[str, list[str]] = {}
            other_errors = []
            def describe_error(problem: dict[str, Any]) -> str:
                kind = str(problem.get("type") or "ERROR")[:40]
                message = " ".join(str(problem.get("message") or "request failed").split())[:180]
                return f"{kind}: {message}"

            if not isinstance(payload.get("data"), dict):
                detail = (describe_error(payload["errors"][0]) if payload.get("errors") else
                          "incomplete response data")
                raise RuntimeError(f"GitHub README lookup failed: {detail}")
            for problem in payload.get("errors") or []:
                path = problem.get("path")
                if (isinstance(path, list) and len(path) >= 2 and path[0] in {
                        f"repo{index}" for index in range(len(names))}
                        and isinstance(path[1], str)
                        and path[1] in {"root", "defaultBranchRef", *README_PATHS}
                        and problem.get("type") != "RATE_LIMITED"):
                    field_errors.setdefault(path[0], []).append(
                        f"GitHub README field {path[1]} failed for {names[int(path[0][4:])]}: "
                        f"{describe_error(problem)}")
                else:
                    other_errors.append(problem)
            if field_errors:
                payload = {**payload, "errors": other_errors}
            try:
                data = github_repository_data(payload, {f"repo{index}" for index in range(len(names))})
            except (RuntimeError, GitHubRateLimitError) as exc:
                if field_errors:
                    detail = "; ".join(message for messages in field_errors.values() for message in messages)
                    raise type(exc)(f"{exc}; {detail}") from exc
                raise
        except Exception as problem:
            if github_request_blocked(problem):
                self.stopped = True
            raise
        result: dict[str, str] = {}
        roots: dict[str, list[dict[str, str]]] = {}
        revisions: dict[str, str | None] = {}
        errors: dict[str, str] = {}
        existing: set[str] = set()
        deferred: set[str] = set()
        for index, full_name in enumerate(names):
            repo = data.get(f"repo{index}")
            if f"repo{index}" in field_errors and repo is None:
                errors[full_name] = "; ".join(field_errors[f"repo{index}"])
                existing.add(full_name)
                continue
            if repo is None:
                continue
            if not isinstance(repo, dict):
                existing.add(full_name)
                errors[full_name] = f"GitHub README lookup returned invalid repository data for {full_name}"
                continue
            if repository_is_nonpublic(repo):
                continue
            existing.add(full_name)
            if f"repo{index}" in field_errors:
                errors[full_name] = "; ".join(field_errors[f"repo{index}"])
                continue
            if "defaultBranchRef" not in repo:
                errors[full_name] = f"GitHub README lookup omitted the branch for {full_name}"
                continue
            branch = repo["defaultBranchRef"]
            if branch is not None and not isinstance(branch, dict):
                errors[full_name] = f"GitHub repository HEAD is unavailable for {full_name}"
                continue
            target = (branch or {}).get("target")
            if branch is not None and not isinstance(target, dict):
                errors[full_name] = f"GitHub repository HEAD is unavailable for {full_name}"
                continue
            revision = str((target or {}).get("oid") or "")
            if branch is not None and not source_artifacts.valid_revision(revision):
                errors[full_name] = f"GitHub repository HEAD is unavailable for {full_name}"
                continue
            root = repo.get("root")
            if root is not None and not isinstance(root, dict):
                errors[full_name] = f"GitHub README root tree is invalid for {full_name}"
                continue
            if branch is None and root is not None:
                errors[full_name] = f"GitHub README root exists without a branch for {full_name}"
                continue
            if branch is not None and (not isinstance(root, dict)
                                       or not isinstance(root.get("entries"), list)):
                errors[full_name] = f"GitHub README lookup omitted the root tree for {full_name}"
                continue
            entries = (root or {}).get("entries") or []
            if any(not isinstance(entry, dict) or not isinstance(entry.get("name"), str)
                   or not source_artifacts.valid_path(entry["name"]) or "/" in entry["name"]
                   or not isinstance(entry.get("type"), str)
                   or entry["type"] not in {"blob", "tree", "commit"}
                   for entry in entries) or len({entry["name"] for entry in entries}) != len(entries):
                errors[full_name] = f"GitHub README root tree is invalid for {full_name}"
                continue
            root_types = {entry["name"]: entry["type"] for entry in entries}
            try:
                self.recover_readme_blobs(full_name, repo, root_types)
            except ReadmeBudgetExhausted:
                deferred.update(names[index:])
                break
            except Exception as problem:
                if github_request_blocked(problem):
                    self.stopped = True
                    raise
                errors[full_name] = f"GitHub README content is incomplete for {full_name}: {problem}"
                continue
            if not readme_repository_complete(repo):
                errors[full_name] = f"GitHub README content is incomplete for {full_name}"
                continue
            revisions[full_name] = revision or None
            text = readme_text(repo)
            if text:
                result[full_name] = text
            roots[full_name] = [
                {"name": entry["name"], "type": entry["type"]} for entry in entries
            ]
        if deferred:
            return existing, result, roots, revisions, errors, deferred
        return existing, result, roots, revisions, errors


def split_date_range(start: date, end: date) -> tuple[tuple[date, date], tuple[date, date]]:
    midpoint = start + timedelta(days=(end - start).days // 2)
    return (start, midpoint), (midpoint + timedelta(days=1), end)


def build_search_query(search_terms: str, qualifier: str, start: date, end: date) -> str:
    def endpoint(value: date) -> str:
        if isinstance(value, datetime):
            return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return value.isoformat()

    return (
        f"{search_terms} is:public fork:false "
        f"{qualifier}:{endpoint(start)}..{endpoint(end)}"
    )


def pushed_in_recent_window(value: str, end: datetime) -> bool:
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RuntimeError(f"Invalid GitHub pushed timestamp: {value}") from exc
    if stamp.tzinfo is None or stamp.utcoffset() is None:
        raise RuntimeError(f"Invalid GitHub pushed timestamp: {value}")
    return stamp.astimezone(timezone.utc) >= end - timedelta(days=1)


def filter_recent_repository_progress(keys: Collection[str], floor: datetime) -> set[str]:
    """Keep successful revisions while their pushes remain in a search overlap."""
    result = set()
    for key in keys:
        stamp = key.rsplit("|", 1)[-1]
        try:
            pushed_at = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        except ValueError:
            continue
        if pushed_at.tzinfo is not None and pushed_at.astimezone(timezone.utc) >= floor:
            result.add(key)
    return result


def search_complete(client: GitHubClient, query_text: str, count: int, rows: list[dict[str, Any]]) -> bool:
    """Whether a search that was read to its end has everything there is to see.

    GitHub counts a few repositories that it never shows, however often it is
    asked. False asks for a second reading, which tells those from rows that
    moved between the pages.
    """
    names = {str(repo.get("nameWithOwner") or "").lower() for repo in rows}
    if len(rows) == len(names) == count:
        return True
    detail = f"{len(rows)} rows, {len(names)} distinct of {count} expected"
    if query_text not in client.short_searches:
        print(f"GitHub returned {detail}; reading the search again through REST")
        client.short_searches[query_text] = count, names
        client.rest_queries.add(query_text)
        return False
    hidden = count - len(rows)
    if (client.short_searches[query_text] == (count, names) and len(rows) == len(names)
            and 0 < hidden <= HIDDEN_LIMIT):
        print(f"GitHub counts {hidden} more than it shows for {query_text}")
        return True
    raise IncompleteSearch(f"GitHub search returned {detail} repositories", count)


def search_range(
    client: GitHubClient,
    search_terms: str,
    qualifier: str,
    start: date,
    end: date,
) -> Iterator[dict[str, Any]]:
    try:
        yield from search_range_pages(client, search_terms, qualifier, start, end)
        return
    except IncompleteSearch as exc:
        if isinstance(start, datetime):
            if (end - start).total_seconds() < 60:
                raise
        elif start == end:
            start = datetime.combine(start, datetime.min.time(), tzinfo=timezone.utc)
            end = start + timedelta(days=1, seconds=-1)
        if exc.count <= 1000:
            client.instability_splits += 1
            if client.instability_splits > SEARCH_INSTABILITY_SPLIT_LIMIT:
                raise IncompleteSearch("GitHub search remained unstable after bounded splits", exc.count) from exc
    if isinstance(start, datetime):
        midpoint = start + timedelta(seconds=int((end - start).total_seconds()) // 2)
        ranges = ((start, midpoint), (midpoint + timedelta(seconds=1), end))
    else:
        ranges = split_date_range(start, end)
    failure = None
    for bounds in reversed(ranges):
        try:
            yield from search_range(client, search_terms, qualifier, *bounds)
        except (RuntimeError, error.URLError, TimeoutError, http.client.HTTPException) as exc:
            if isinstance(exc, ReadmeBudgetExhausted) and failure is not None:
                raise failure from exc
            if (isinstance(exc, (IncompleteSearch, ReadmeBudgetExhausted))
                    or github_request_blocked(exc)):
                raise
            failure = failure or exc
    if failure is not None:
        raise failure


def search_range_pages(
    client: GitHubClient,
    search_terms: str,
    qualifier: str,
    start: date,
    end: date,
    first_page: dict[str, Any] | None = None,
) -> Iterator[dict[str, Any]]:
    query_text = build_search_query(search_terms, qualifier, start, end)
    if first_page is None:
        first_page = client.search_page(query_text)
    count = first_page.get("repositoryCount")
    if type(count) is not int or count < 0:
        raise IncompleteSearch(f"GitHub search returned an invalid count for {query_text}")

    if count > 1000:
        raise IncompleteSearch(f"GitHub search returned more than 1000 repositories for {query_text}", count)

    print(f"GitHub {qualifier} {start}..{end}: {count} repositories")
    page = first_page
    started_rest = query_text in client.rest_queries
    rows: list[dict[str, Any]] = []
    cursors: set[str] = set()
    while True:
        for repo in page.get("nodes") or []:
            if repo:
                rows.append(repo)
        page_info = page.get("pageInfo") or {}
        if not page_info.get("hasNextPage"):
            break
        cursor = str(page_info.get("endCursor") or "")
        if not cursor or cursor in cursors:
            raise RuntimeError("GitHub search returned an invalid pagination cursor")
        cursors.add(cursor)
        page = client.search_page(query_text, cursor)
        if not started_rest and query_text in client.rest_queries:
            # A mid-page GraphQL failure returns REST page one. Verify that
            # result on its own; GraphQL nodes cannot fill missing REST rows, nor
            # does half a reading confirm that they are hidden.
            client.short_searches[query_text] = None
            yield from search_range_pages(client, search_terms, qualifier, start, end, page)
            return
        page_count = page.get("repositoryCount")
        if type(page_count) is not int or page_count < 0:
            raise IncompleteSearch(f"GitHub search returned an invalid count for {query_text}")
        if page_count != count:
            if query_text not in client.rest_queries:
                print(f"GitHub GraphQL search count changed from {count} to {page_count}; retrying complete query through REST")
                client.rest_queries.add(query_text)
                yield from search_range_pages(client, search_terms, qualifier, start, end)
                return
            raise IncompleteSearch(f"GitHub search count changed from {count} to {page_count} for {query_text}",
                                   max(count, page_count))
    if search_complete(client, query_text, count, rows):
        yield from rows
    else:
        yield from search_range_pages(client, search_terms, qualifier, start, end)


def search_readme_window(client: GitHubClient, start: datetime, end: datetime,
                         deadline: float | None = None) -> Iterator[dict[str, Any]]:
    """Use small, complete snapshots so a busy hour cannot drift across pages."""
    terms = "CVE- in:readme"

    cursor = start.replace(microsecond=0)
    limit = end.replace(microsecond=0)
    while cursor <= limit:
        if deadline is not None and time.monotonic() >= deadline:
            raise ReadmeBudgetExhausted("README discovery time budget reached")
        slice_end = min(limit, cursor + timedelta(minutes=10, seconds=-1))
        yield from search_range(client, terms, "pushed", cursor, slice_end)
        cursor = slice_end + timedelta(seconds=1)


def search_without_range(client: GitHubClient, search_terms: str,
                         first_page: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
    query_text = f"{search_terms} is:public fork:false"
    page = first_page if first_page is not None else client.search_page(query_text)
    started_rest = query_text in client.rest_queries
    count = page.get("repositoryCount")
    if type(count) is not int or count < 0:
        raise IncompleteSearch(f"GitHub search returned an invalid count for {query_text}")
    if count > 1000:
        yield from search_range(client, search_terms, "created", date(2008, 1, 1), datetime.now(timezone.utc).date())
        return
    cursors: set[str] = set()
    rows: list[dict[str, Any]] = []
    while True:
        page_count = page.get("repositoryCount")
        if type(page_count) is not int or page_count < 0:
            raise IncompleteSearch(f"GitHub search returned an invalid count for {query_text}")
        if page_count != count:
            raise RuntimeError(f"GitHub search count changed from {count} to {page_count} for {query_text}")
        for repo in page.get("nodes") or []:
            if repo:
                rows.append(repo)
        page_info = page.get("pageInfo") or {}
        if not page_info.get("hasNextPage"):
            break
        cursor = str(page_info.get("endCursor") or "")
        if not cursor or cursor in cursors:
            raise RuntimeError("GitHub search returned an invalid pagination cursor")
        cursors.add(cursor)
        page = client.search_page(query_text, cursor)
        if not started_rest and query_text in client.rest_queries:
            # A mid-page GraphQL failure returns REST page one. Verify that
            # result on its own; GraphQL nodes cannot fill missing REST rows, nor
            # does half a reading confirm that they are hidden.
            client.short_searches[query_text] = None
            yield from search_without_range(client, search_terms, page)
            return
    if search_complete(client, query_text, count, rows):
        yield from rows
    else:
        yield from search_without_range(client, search_terms)


def discovery_search_terms(identifier: str) -> list[str]:
    return [
        f'"{identifier}" in:name,description,topics',
        f'"{identifier}" poc in:readme',
        f'"{identifier}" exploit in:readme',
        f'"{identifier}" "proof of concept" in:readme',
        f'"{identifier}" reproducer in:readme',
    ]


def discover_github_pocs(
    token: str,
    *,
    years: Iterable[int],
    lookback_days: int,
    backfill: bool,
    cve_filter: set[str],
    window_end: date | None = None,
    checkpoints: dict[str, str] | None = None,
    artifact_cache_write: bool = True,
    failures: list[str] | None = None,
    completed_years: set[int] | None = None,
    searched_ends: dict[int, date] | None = None,
    rotating_year: int | None = None,
    include_created: bool = False,
    created_window_end: datetime | None = None,
    created_checkpoint: str | None = None,
    completed_created: list[datetime] | None = None,
    include_pushed_names: bool = False,
    pushed_window_end: datetime | None = None,
    pushed_checkpoint: str | None = None,
    pushed_processed: set[str] | None = None,
    completed_pushed: list[datetime] | None = None,
    include_descriptions: bool = False,
    description_window_end: datetime | None = None,
    description_checkpoint: str | None = None,
    description_processed: set[str] | None = None,
    description_pending: dict[tuple[str, str], dict[str, str]] | None = None,
    completed_description: list[datetime] | None = None,
    include_readmes: bool = False,
    readme_window_end: datetime | None = None,
    readme_checkpoint: str | None = None,
    readme_processed: set[str] | None = None,
    readme_tree_progress: dict[str, Any] | None = None,
    readme_budget_seconds: int | None = None,
    completed_readme: list[datetime] | None = None,
    completed_readme_current: list[datetime] | None = None,
) -> dict[str, list[str]]:
    client = GitHubClient(token)
    blacklist = load_blacklist()
    discovered: dict[str, list[str]] = defaultdict(list)
    scoped_exclusions: dict[str, set[str]] = defaultdict(set)
    for row in source_artifacts.exclusion_rows():
        if row.get("revision_scoped"):
            scoped_exclusions[row["repository"].lower()].add(row["cve"])
    repositories: dict[str, dict[str, Any]] = {}
    repository_topics: dict[str, Any] = {}
    created_repo_cves: dict[str, set[str]] = defaultdict(set)
    pushed_repo_cves: dict[str, set[str]] = defaultdict(set)
    description_repo_cves: dict[str, set[str]] = defaultdict(set)
    description_repo_keys: dict[str, set[str]] = defaultdict(set)
    readme_repo_cves: dict[str, set[str]] = defaultdict(set)
    readme_repo_windows: dict[str, set[int]] = defaultdict(set)
    readme_repo_keys: dict[str, str] = {}
    readme_priority_order: dict[str, int] = {}
    readme_lane: dict[str, int] = {}
    deferred_readme_backlog: set[str] = set()
    readme_backlog_ends: list[datetime] = []
    readme_failed_windows: set[int] = set()
    readme_scan_end: datetime | None = None
    readme_current_index: int | None = None
    searched_repo_years: dict[str, set[int]] = defaultdict(set)
    target_years = list(years)
    failed_years: set[int] = set()
    created_failed = False
    created_scan_end: datetime | None = None
    pushed_scan_end: datetime | None = None
    pushed_failed = False
    pushed_capped = False
    pushed_repo_keys: dict[str, set[str]] = defaultdict(set)
    pushed_success_keys: set[str] = set()
    description_scan_end: datetime | None = None
    description_failed = False
    description_capped = False
    description_success_keys: set[str] = set()
    description_pending_rows = description_pending if description_pending is not None else {}
    pending_readme_counts: dict[str, int] = defaultdict(int)
    pending_readme_replayed: dict[str, datetime] = {}
    oldest_replay = datetime.min.replace(tzinfo=timezone.utc)
    for pair, row in description_pending_rows.items():
        _, name = pair
        pending_readme_counts[name] += 1
        replayed = row.get("last_replayed_at")
        stamp = (datetime.fromisoformat(str(replayed)).astimezone(timezone.utc)
                 if replayed else oldest_replay)
        pending_readme_replayed[name] = max(pending_readme_replayed.get(name, oldest_replay), stamp)
    pending_readme_names = set(pending_readme_counts)
    processed_readme_names = {key.rsplit("|", 1)[0] for key in (readme_processed or set())}
    pending_readme_priority = sorted(pending_readme_counts,
                                     key=lambda name: (pending_readme_replayed[name],
                                                       name in processed_readme_names,
                                                       -pending_readme_counts[name], name))[:16]
    readme_only = include_readmes and not (
        target_years or include_created or include_pushed_names or include_descriptions or cve_filter)
    if readme_only and readme_tree_progress is not None:
        for name in list(readme_tree_progress):
            if is_blacklisted_repo(name, blacklist):
                readme_tree_progress.pop(name, None)
    pending_tree_names = set(readme_tree_progress or {}) if readme_only else set()
    readme_deadline = (time.monotonic() + readme_budget_seconds
                       if readme_only and readme_budget_seconds is not None else None)
    commit_reserve = min(60, readme_budget_seconds / 6) if readme_deadline is not None else 0
    tree_reserve = min(60, readme_budget_seconds / 6) if readme_deadline is not None else 0
    hydrate_reserve = min(90, readme_budget_seconds / 4) if readme_deadline is not None else 0
    backlog_reserve = min(90, readme_budget_seconds / 4) if readme_deadline is not None else 0
    readme_tree_deadline = readme_deadline - commit_reserve if readme_deadline is not None else None
    readme_hydration_deadline = (readme_tree_deadline - tree_reserve
                                 if readme_tree_deadline is not None else None)
    readme_current_search_deadline = (readme_hydration_deadline - hydrate_reserve
                                      if readme_hydration_deadline is not None else None)
    readme_backlog_search_deadline = (readme_current_search_deadline - backlog_reserve
                                      if readme_current_search_deadline is not None else None)
    client.request_deadline = readme_current_search_deadline
    if cve_filter:
        target_years = sorted({int(cve_id.split("-")[1]) for cve_id in cve_filter})

    def preserve_topics(repo: dict[str, Any]) -> dict[str, Any]:
        full_name = str(repo.get("nameWithOwner") or "")
        lower_name = full_name.lower()
        if "repositoryTopics" in repo:
            repository_topics[lower_name] = repo["repositoryTopics"]
        elif lower_name in repository_topics:
            repo = {**repo, "repositoryTopics": repository_topics[lower_name]}
        return repo

    def remember(repo: dict[str, Any]) -> None:
        full_name = str(repo.get("nameWithOwner") or "")
        if full_name and not repository_is_nonpublic(repo) and not is_blacklisted_repo(full_name, blacklist):
            repo = preserve_topics(repo)
            repositories[full_name] = repo

    def collect(repo: dict[str, Any], year: int, allowed_cves: set[str] | None = None) -> set[str]:
        url = str(repo.get("url") or "").rstrip("/")
        if not url.startswith("https://github.com/"):
            return set()
        cves = qualifying_repo_cves(repo, year, blacklist)
        if readme_tree_deadline is not None and time.monotonic() >= readme_tree_deadline:
            raise ReadmeBudgetExhausted("README classification time budget reached")
        if allowed_cves is not None:
            cves &= allowed_cves
        name = str(repo.get("nameWithOwner") or "").lower()
        scoped = scoped_exclusions.get(name, set())
        if cves and not source_artifacts.repository_revision(repo):
            if cves & scoped:
                commit = http_json(f"https://api.github.com/repos/{quote(name, safe='/')}/commits/HEAD",
                                   headers=client.headers)
                revision = str(commit.get("sha") or "") if isinstance(commit, dict) else ""
                if not source_artifacts.valid_revision(revision):
                    raise RuntimeError(f"GitHub repository HEAD is unavailable for {name}")
                repo["revision"] = revision
                cves = qualifying_repo_cves(repo, year, blacklist)
                if readme_tree_deadline is not None and time.monotonic() >= readme_tree_deadline:
                    raise ReadmeBudgetExhausted("README classification time budget reached")
                if allowed_cves is not None:
                    cves &= allowed_cves
        if name in description_repo_cves:
            cves = {cve for cve in cves if (
                source_artifacts.approved_artifact_links(repo, cve)
                or (root_has_cve_artifact(repo, cve)
                    and readme_has_poc_snippet(readme_text(repo), cve, name))
            )}
        if name in readme_repo_cves:
            # A broad README hit is not source evidence. A generic sibling
            # exploit directory can describe an unrelated CVE report.
            cves = {cve for cve in cves if cve not in readme_repo_cves[name] or (
                source_artifacts.approved_artifact_links(repo, cve)
                or root_has_cve_artifact(repo, cve)
                or readme_has_poc_snippet(readme_text(repo), cve, name)
            )}
        for cve_id in cves:
            if cve_filter and cve_id not in cve_filter:
                continue
            links = source_artifacts.approved_artifact_links(repo, cve_id)
            if not links:
                # The root URL has no revision. Pin a rediscovered scoped pair
                # so an older candidate cache cannot hide its new HEAD.
                revision = source_artifacts.repository_revision(repo)
                links = [f"{url}/tree/{revision}" if cve_id in scoped and revision else url]
            for link in links:
                if link not in discovered[cve_id]:
                    discovered[cve_id].append(link)
        return cves

    if cve_filter:
        for cve_id in sorted(cve_filter):
            for terms in discovery_search_terms(cve_id):
                try:
                    for repo in search_without_range(client, terms):
                        remember(repo)
                except (RuntimeError, error.URLError, TimeoutError, http.client.HTTPException) as exc:
                    if failures is None:
                        raise
                    failures.append(f"GitHub {terms}: {exc}")
                    if github_request_blocked(exc):
                        return discovered
                    failed_years.add(int(cve_id.split("-")[1]))
    else:
        end = window_end or datetime.now(timezone.utc).date()
        for year in target_years:
            if backfill:
                qualifiers = ("created",)
                start = date(2008, 1, 1)
                year_end = end
            else:
                qualifiers = ("pushed", "created") if include_created else ("pushed",)
                previous = (checkpoints or {}).get(str(year))
                anchor = min(end, date.fromisoformat(previous)) if previous else end
                start = anchor - timedelta(days=max(1, lookback_days))
                year_end = (end if year == rotating_year else
                            min(end, anchor + timedelta(days=DISCOVERY_WINDOW_DAYS)))
            if searched_ends is not None:
                searched_ends[year] = year_end
            windows = [(start, year_end)]
            if not backfill and year_end < end:
                recent_start = max(year_end + timedelta(days=1),
                                   end - timedelta(days=max(1, lookback_days)))
                windows.append((recent_start, end))
            for qualifier in qualifiers:
                for scan_start, scan_end in windows:
                    print(f"GitHub CVE-{year}: {qualifier} {scan_start}..{scan_end}", flush=True)
            for terms in discovery_search_terms(f"CVE-{year}"):
                for qualifier in qualifiers:
                    for index, (scan_start, scan_end) in enumerate(windows):
                        try:
                            for repo in search_range(client, terms, qualifier, scan_start, scan_end):
                                remember(repo)
                                searched_repo_years[str(repo.get("nameWithOwner") or "").lower()].add(year)
                        except (RuntimeError, error.URLError, TimeoutError, http.client.HTTPException) as exc:
                            if failures is None:
                                raise
                            failures.append(f"GitHub {terms} {qualifier} {scan_start}..{scan_end}: {exc}")
                            if github_request_blocked(exc):
                                return discovered
                            if index == 0:
                                failed_years.add(year)

        if include_created and not backfill:
            created_end = created_window_end or datetime.combine(end, datetime.max.time(), tzinfo=timezone.utc)
            created_end = created_end.astimezone(timezone.utc)
            previous = datetime.fromisoformat(created_checkpoint) if created_checkpoint else created_end
            anchor = min(created_end, previous)
            created_scan_end = min(created_end, anchor + timedelta(days=1))
            windows = [(anchor - timedelta(days=1), created_scan_end)]
            if created_scan_end < created_end:
                windows.append((max(created_scan_end, created_end - timedelta(days=1)), created_end))
            for scan_start, scan_end in windows:
                try:
                    for repo in search_range(client, "CVE- in:name", "created", scan_start, scan_end):
                        name = str(repo.get("nameWithOwner") or "")
                        cves = extract_cves(normalise_identity(name.rsplit("/", 1)[-1]))
                        if cves:
                            remember(repo)
                            created_repo_cves[name.lower()].update(cves)
                except (RuntimeError, error.URLError, TimeoutError, http.client.HTTPException) as exc:
                    if failures is None:
                        raise
                    failures.append(f"GitHub CVE-named created {scan_start}..{scan_end}: {exc}")
                    if github_request_blocked(exc):
                        return discovered
                    created_failed = True

        if include_pushed_names and not backfill:
            pushed_end = (pushed_window_end or datetime.combine(end, datetime.max.time(),
                          tzinfo=timezone.utc)).astimezone(timezone.utc)
            previous = datetime.fromisoformat(pushed_checkpoint) if pushed_checkpoint else pushed_end
            anchor = min(pushed_end, previous)
            pushed_scan_end = min(pushed_end, anchor + timedelta(days=1))
            windows = [(anchor - timedelta(days=1), pushed_scan_end)]
            if pushed_scan_end < pushed_end:
                windows.append((max(pushed_scan_end, pushed_end - timedelta(days=1)), pushed_end))
            candidates: dict[str, tuple[dict[str, Any], set[str], str]] = {}
            recent_keys: set[str] = set()
            for scan_start, scan_end in windows:
                try:
                    for repo in search_range(client, "CVE- in:name", "pushed", scan_start, scan_end):
                        name = str(repo.get("nameWithOwner") or "")
                        cves = {cve for cve in extract_cves(normalise_identity(name.rsplit("/", 1)[-1]))
                                if int(cve.split("-")[1]) <= pushed_end.year - 2
                                and int(cve.split("-")[1]) not in target_years}
                        if not cves or repository_is_nonpublic(repo) or is_blacklisted_repo(name, blacklist):
                            continue
                        pushed_at = str(repo.get("pushedAt") or "")
                        if not pushed_at:
                            raise RuntimeError(f"GitHub pushed timestamp is unavailable for {name}")
                        key = f"{name.lower()}|{pushed_at}"
                        candidates[key] = (preserve_topics(repo), cves, name.lower())
                        if pushed_in_recent_window(pushed_at, pushed_end):
                            recent_keys.add(key)
                except (RuntimeError, error.URLError, TimeoutError, http.client.HTTPException) as exc:
                    if failures is None:
                        raise
                    failures.append(f"GitHub CVE-named pushed {scan_start}..{scan_end}: {exc}")
                    if github_request_blocked(exc):
                        return discovered
                    pushed_failed = True
            remaining = sorted(set(candidates) - (pushed_processed or set()),
                               key=lambda key: (key.rsplit("|", 1)[-1], key))
            pushed_capped = len(remaining) > PUSHED_NAME_CANDIDATE_LIMIT
            selected = remaining[:PUSHED_NAME_CANDIDATE_LIMIT]
            if pushed_capped and recent_keys:
                recent = [key for key in remaining if key in recent_keys]
                backlog = [key for key in remaining if key not in recent_keys]
                selected = backlog[:PUSHED_NAME_CANDIDATE_LIMIT // 2] + recent[:PUSHED_NAME_CANDIDATE_LIMIT // 2]
                selected_set = set(selected)
                for key in remaining:
                    if len(selected) == PUSHED_NAME_CANDIDATE_LIMIT:
                        break
                    if key not in selected_set:
                        selected.append(key)
            for key in selected:
                repo, cves, name = candidates[key]
                remember(repo)
                pushed_repo_cves[name].update(cves)
                pushed_repo_keys[name].add(key)

        if include_descriptions and not backfill:
            description_end = (description_window_end or datetime.combine(end, datetime.max.time(),
                               tzinfo=timezone.utc)).astimezone(timezone.utc)
            previous = datetime.fromisoformat(description_checkpoint) if description_checkpoint else description_end
            anchor = min(description_end, previous)
            description_scan_end = min(description_end, anchor + timedelta(days=1))
            windows = [(anchor - timedelta(days=1), description_scan_end)]
            if description_scan_end < description_end:
                windows.append((max(description_scan_end, description_end - timedelta(days=1)), description_end))
            candidates: dict[str, tuple[dict[str, Any], set[str], str]] = {}
            recent_keys: set[str] = set()
            for scan_start, scan_end in windows:
                try:
                    for repo in search_range(client, "CVE- in:description", "pushed", scan_start, scan_end):
                        name = str(repo.get("nameWithOwner") or "")
                        basename = normalise_identity(name.rsplit("/", 1)[-1])
                        name_cves = extract_cves(basename)
                        cves = {cve for cve in extract_cves(str(repo.get("description") or ""))
                                if int(cve.split("-")[1]) <= description_end.year - 2
                                and int(cve.split("-")[1]) not in target_years and cve not in name_cves}
                        if not cves or repo.get("isFork") or repository_is_nonpublic(repo) \
                                or is_blacklisted_repo(name, blacklist):
                            continue
                        pushed_at = str(repo.get("pushedAt") or "")
                        if not pushed_at:
                            raise RuntimeError(f"GitHub pushed timestamp is unavailable for {name}")
                        key = f"{name.lower()}|{pushed_at}"
                        candidates[key] = (preserve_topics(repo), cves, name.lower())
                        if pushed_in_recent_window(pushed_at, description_end):
                            recent_keys.add(key)
                except (RuntimeError, error.URLError, TimeoutError, http.client.HTTPException) as exc:
                    if failures is None:
                        raise
                    failures.append(f"GitHub CVE description pushed {scan_start}..{scan_end}: {exc}")
                    if github_request_blocked(exc):
                        return discovered
                    description_failed = True
            remaining = sorted(set(candidates) - (description_processed or set()),
                               key=lambda key: (key.rsplit("|", 1)[-1], key))
            description_capped = len(remaining) > DESCRIPTION_CANDIDATE_LIMIT
            selected = remaining[:DESCRIPTION_CANDIDATE_LIMIT]
            if description_capped and recent_keys:
                recent = [key for key in remaining if key in recent_keys]
                backlog = [key for key in remaining if key not in recent_keys]
                selected = backlog[:DESCRIPTION_CANDIDATE_LIMIT // 2] + recent[:DESCRIPTION_CANDIDATE_LIMIT // 2]
                selected_set = set(selected)
                for key in remaining:
                    if len(selected) == DESCRIPTION_CANDIDATE_LIMIT:
                        break
                    if key not in selected_set:
                        selected.append(key)
            for key in selected:
                repo, cves, name = candidates[key]
                remember(repo)
                description_repo_cves[name].update(cves)
                description_repo_keys[name].add(key)

        if include_readmes and not backfill:
            readme_end = (readme_window_end or datetime.combine(end, datetime.max.time(),
                          tzinfo=timezone.utc)).astimezone(timezone.utc)
            readme_scan_end = readme_end
            previous = (datetime.fromisoformat(readme_checkpoint).astimezone(timezone.utc)
                        if readme_checkpoint else readme_end - timedelta(days=1))
            anchor = min(readme_end, previous)
            windows: list[tuple[datetime, datetime, int]] = []
            backlog_buckets: list[tuple[datetime, datetime, int]] = []
            current_start = readme_end - timedelta(hours=1) - README_OVERLAP
            current_covered: set[int] = set()
            for index in range(README_BACKLOG_HOURS):
                if anchor >= readme_end:
                    break
                bucket_end = min(readme_end, anchor + timedelta(hours=1))
                backlog_buckets.append((anchor, bucket_end, index))
                readme_backlog_ends.append(bucket_end)
                if bucket_end > current_start:
                    current_covered.add(index)
                older_end = min(bucket_end, current_start) - timedelta(seconds=1)
                if anchor <= older_end:
                    windows.append((anchor, older_end, index))
                anchor = bucket_end
            # The recent window repeats for indexing delay. Older buckets are
            # already aged and need one disjoint scan each. The current scan
            # also completes any backlog portion it covers.
            readme_current_index = -1
            windows.insert(0, (current_start, readme_end, readme_current_index))
            for position, (scan_start, scan_end, index) in enumerate(windows):
                search_deadline = (readme_current_search_deadline if index == readme_current_index
                                   else readme_backlog_search_deadline)
                client.request_deadline = search_deadline
                if search_deadline is not None and time.monotonic() >= search_deadline:
                    readme_failed_windows.update(row[2] for row in windows[position:])
                    if position == 0:
                        readme_failed_windows.update(current_covered)
                    break
                try:
                    for repo in search_readme_window(client, scan_start, scan_end, search_deadline):
                        if search_deadline is not None and time.monotonic() >= search_deadline:
                            raise ReadmeBudgetExhausted("README discovery time budget reached")
                        name = str(repo.get("nameWithOwner") or "")
                        if not name or repository_is_nonpublic(repo) or is_blacklisted_repo(name, blacklist):
                            continue
                        lower_name = name.lower()
                        readme_repo_windows[lower_name].add(index)
                        if index == readme_current_index and current_covered:
                            pushed_at = str(repo.get("pushedAt") or "")
                            if not pushed_at:
                                raise RuntimeError(f"GitHub pushed timestamp is unavailable for {name}")
                            try:
                                pushed = datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))
                            except ValueError as exc:
                                raise RuntimeError(f"Invalid GitHub pushed timestamp for {name}") from exc
                            if pushed.tzinfo is None:
                                raise RuntimeError(f"GitHub pushed timestamp has no timezone for {name}")
                            pushed = pushed.astimezone(timezone.utc)
                            readme_repo_windows[lower_name].update(
                                bucket_index for bucket_start, bucket_end, bucket_index in backlog_buckets
                                if bucket_index in current_covered and bucket_start <= pushed < bucket_end)
                        key = f"{lower_name}|{repo.get('pushedAt') or ''}"
                        if key >= readme_repo_keys.get(lower_name, ""):
                            readme_repo_keys[lower_name] = key
                            if not readme_only or key not in (readme_processed or set()) \
                                    or lower_name in pending_readme_names:
                                remember(repo)
                except (RuntimeError, error.URLError, TimeoutError, http.client.HTTPException) as exc:
                    if failures is None:
                        raise
                    if not isinstance(exc, ReadmeBudgetExhausted):
                        failures.append(f"GitHub old-year README pushed {scan_start}..{scan_end}: {exc}")
                    readme_failed_windows.add(index)
                    if index == readme_current_index:
                        readme_failed_windows.update(current_covered)
                    if github_request_blocked(exc) or isinstance(exc, ReadmeBudgetExhausted):
                        if github_request_blocked(exc):
                            client.stopped = True
                        readme_failed_windows.update(row[2] for row in windows[position + 1:])
                        break
            client.request_deadline = readme_hydration_deadline
            if readme_only:
                for name, key in readme_repo_keys.items():
                    if (key in (readme_processed or set()) and name in pending_readme_names
                            and name not in pending_tree_names):
                        readme_repo_windows[name] = {-2}
                unprocessed = [name for name, key in readme_repo_keys.items()
                               if key not in (readme_processed or set()) or name in pending_readme_names]
                replay_candidates = {name for name in unprocessed if readme_repo_windows[name] == {-2}}
                replay_names = ([name for name in pending_readme_priority if name in replay_candidates]
                                + sorted(replay_candidates - set(pending_readme_priority)))[:16]
                current_names = sorted(
                    (name for name in unprocessed if readme_current_index in readme_repo_windows[name]),
                    key=lambda name: (readme_repo_keys[name].rsplit("|", 1)[-1], name), reverse=True)
                backlog_names = sorted(set(unprocessed) - set(current_names) - replay_candidates)
                pending_order = {name: index for index, name in enumerate(pending_readme_priority)}

                def prioritized(names: list[str]) -> list[str]:
                    original_order = {name: index for index, name in enumerate(names)}
                    return sorted(names, key=lambda name: (name not in pending_tree_names,
                                  name not in pending_order, pending_order.get(name, 0),
                                  original_order[name]))

                current_names = prioritized(current_names)
                backlog_names = prioritized(backlog_names)
                selected_order = (current_names + replay_names
                                  + backlog_names[:README_BACKLOG_CANDIDATE_LIMIT])
                selected = set(selected_order)
                readme_priority_order = {name: index for index, name in enumerate(selected_order)}
                readme_lane = ({name: 0 for name in current_names}
                               | {name: 1 for name in replay_names}
                               | {name: 2 for name in backlog_names[:README_BACKLOG_CANDIDATE_LIMIT]})
                deferred_readme_backlog = set(backlog_names[README_BACKLOG_CANDIDATE_LIMIT:])
                for name in set(unprocessed) - selected:
                    readme_failed_windows.update(readme_repo_windows[name])
                repositories = {name: repo for name, repo in repositories.items()
                                if name.lower() in selected}
                print(f"README candidates: replay {len(replay_names)}, current {len(current_names)} "
                      f"({len(current_names)} selected), "
                      f"backlog {len(backlog_names)} "
                      f"({min(len(backlog_names), README_BACKLOG_CANDIDATE_LIMIT)} selected)")

    # Deferred reviewed work survives the moving search window. Refresh its HEAD
    # before resuming so a stale candidate cache cannot approve changed bytes.
    replay_all_years = include_created and not backfill and not cve_filter
    pending_cves = {row["cve"] for row in source_artifacts.load_reviews()
                    if (replay_all_years or int(row["cve"].split("-")[1]) in target_years)
                    and (not cve_filter or row["cve"] in cve_filter)}
    pending_names = source_artifacts.pending_reviewed_names(cves=pending_cves, blacklist=blacklist)
    if readme_only and description_pending_rows:
        pending_names.extend(name for name in pending_readme_priority if name not in pending_names)
    if readme_only:
        pending_names.extend(name for name in sorted(pending_tree_names) if name not in pending_names)
    pending_repo_cves = {name.lower(): source_artifacts.reviewed_cves(name) & pending_cves
                         for name in pending_names}
    missing = [name for name in pending_names if name.lower() not in {n.lower() for n in repositories}
               and name.lower() not in deferred_readme_backlog
               and (pending_repo_cves[name.lower()] or readme_only and
                    (name in pending_readme_names or name.lower() in pending_tree_names))
               and not is_blacklisted_repo(name, blacklist)]
    def refresh_missing_repositories() -> None:
        if not missing:
            return
        if (readme_only and readme_hydration_deadline is not None
                and time.monotonic() >= readme_hydration_deadline):
            return
        if not client.stopped:
            aliases = []
            for index, full_name in enumerate(missing):
                owner, name = full_name.split("/", 1)
                aliases.append(f"repo{index}: repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) "
                               "{ nameWithOwner url description isFork isPrivate visibility pushedAt defaultBranchRef { target { oid } } }")
            try:
                payload = http_json(GITHUB_GRAPHQL_URL, headers=client.headers,
                                    data={"query": "query { " + " ".join(aliases) + " rateLimit { remaining resetAt } }"},
                                    deadline=client.request_deadline,
                                    should_stop=lambda: client.stopped)
                replay, alias_errors = github_repository_data(
                    payload, {f"repo{index}" for index in range(len(missing))}, allow_partial=True)

                def replay_failure(name: str, message: str) -> None:
                    if failures is None:
                        raise RuntimeError(message)
                    failures.append(message)
                    failed_years.update(int(cve.split("-")[1]) for cve in pending_repo_cves[name.lower()]
                                        if int(cve.split("-")[1]) in target_years)
                    if readme_only and name.lower() in pending_tree_names and readme_current_index is not None:
                        readme_failed_windows.add(readme_current_index)

                for index in range(len(missing)):
                    if f"repo{index}" in alias_errors:
                        replay_failure(missing[index], f"GitHub repository replay failed for {missing[index]}: "
                                       f"{alias_errors[f'repo{index}']}")
                        continue
                    repo = replay.get(f"repo{index}")
                    if repo is not None and not isinstance(repo, dict):
                        replay_failure(missing[index], f"GitHub repository replay is invalid for {missing[index]}")
                        continue
                    if repo is None or repository_is_nonpublic(repo):
                        if readme_tree_progress is not None:
                            readme_tree_progress.pop(missing[index].lower(), None)
                        continue
                    canonical = repo.get("nameWithOwner")
                    if not valid_search_repository(repo):
                        replay_failure(missing[index], f"GitHub repository replay is invalid for {missing[index]}")
                        continue
                    old_name, new_name = missing[index].lower(), canonical.lower()
                    if is_blacklisted_repo(canonical, blacklist):
                        if readme_tree_progress is not None:
                            readme_tree_progress.pop(old_name, None)
                            readme_tree_progress.pop(new_name, None)
                        for pair in list(description_pending_rows):
                            if pair[1] in {old_name, new_name}:
                                description_pending_rows.pop(pair)
                        continue
                    if old_name != new_name:
                        for pair, row in list(description_pending_rows.items()):
                            if pair[1] != old_name:
                                continue
                            moved = {**row, "repository": canonical}
                            target = (pair[0], new_name)
                            if target in description_pending_rows:
                                current = description_pending_rows[target]
                                moved = {**moved, **current, "repository": canonical}
                                replayed = [datetime.fromisoformat(str(value)).astimezone(timezone.utc)
                                            for value in (row.get("last_replayed_at"), current.get("last_replayed_at"))
                                            if value]
                                if replayed:
                                    moved["last_replayed_at"] = max(replayed).isoformat()
                            description_pending_rows[target] = moved
                            description_pending_rows.pop(pair)
                        if old_name in pending_readme_names:
                            pending_readme_names.discard(old_name)
                            pending_readme_names.add(new_name)
                    if readme_only and new_name != old_name and readme_tree_progress is not None:
                        previous_progress = readme_tree_progress.pop(old_name, None)
                        if previous_progress is not None:
                            readme_tree_progress.setdefault(new_name, previous_progress)
                    if readme_only and new_name in deferred_readme_backlog:
                        continue
                    remember(repo)
                    if readme_only and (new_name in pending_readme_names or old_name in pending_tree_names):
                        if not readme_repo_windows[new_name] - {-2}:
                            if old_name in pending_tree_names:
                                readme_repo_windows[new_name].discard(-2)
                                readme_repo_windows[new_name].add(readme_current_index)
                            else:
                                readme_repo_windows[new_name].add(-2)
                        readme_repo_keys[new_name] = f"{new_name}|{repo.get('pushedAt') or ''}"
                        readme_priority_order[new_name] = readme_priority_order.get(
                            new_name, readme_priority_order.get(old_name, -1))
                        readme_lane.setdefault(new_name, 1)
                if artifact_cache_write and not readme_only:
                    source_artifacts.mark_pending_checked(missing)
            except (RuntimeError, error.URLError, TimeoutError, http.client.HTTPException) as exc:
                if failures is None:
                    raise
                if not isinstance(exc, ReadmeBudgetExhausted):
                    failures.append(f"Reviewed repository refresh: {exc}")
                if github_request_blocked(exc):
                    client.stopped = True
                if (readme_only and readme_current_index is not None
                        and any(name.lower() in pending_tree_names for name in missing)):
                    readme_failed_windows.add(readme_current_index)
                failed_years.update(int(cve.split("-")[1]) for name in missing
                                    for cve in pending_repo_cves[name.lower()]
                                    if int(cve.split("-")[1]) in target_years)

    def process_phase(phase_names: list[str]) -> None:
        nonlocal created_failed, pushed_failed, description_failed
        names = (sorted(phase_names, key=lambda name: readme_priority_order.get(name.lower(), 10**9))
                 if readme_only else sorted(phase_names))
        lanes = ([name for name in names if readme_lane.get(name.lower(), 1) == lane]
                 for lane in (0, 1, 2)) if readme_only else [names]
        batches = [lane_names[offset : offset + 10] for lane_names in lanes
                   for offset in range(0, len(lane_names), 10)]
        completed = 0
        existing_names: set[str] = set()
        unavailable_names: set[str] = set()
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = {}
            next_batch = 0

            def submit_batches() -> None:
                nonlocal next_batch
                while next_batch < len(batches) and len(futures) < 4 and not client.stopped:
                    # A GraphQL request can retry three times. Leave time to save
                    # accepted links and checkpoints before the workflow deadline.
                    if (readme_hydration_deadline is not None
                            and time.monotonic() >= readme_hydration_deadline):
                        break
                    batch = batches[next_batch]
                    futures[executor.submit(client.fetch_readmes, batch)] = batch
                    next_batch += 1

            submit_batches()
            while futures:
                done, _ = wait(tuple(futures), return_when=FIRST_COMPLETED)
                for future in done:
                    batch = futures.pop(future)
                    try:
                        hydration = future.result()
                        existing, readmes, roots = hydration[:3]
                        revisions = hydration[3] if len(hydration) > 3 else {}
                        hydration_errors = hydration[4] if len(hydration) > 4 else {}
                        deferred_names = hydration[5] if len(hydration) > 5 else set()
                    except Exception as exc:
                        if failures is not None:
                            if not isinstance(exc, ReadmeBudgetExhausted):
                                failures.append(f"README batch starting with {batch[0]}: {exc}")
                            if github_request_blocked(exc):
                                client.stopped = True
                                for pending in futures:
                                    pending.cancel()
                            failed_years.update(year for name in batch
                                                for year in searched_repo_years.get(name.lower(), set())
                                                if year in target_years)
                            failed_years.update(int(cve.split("-")[1]) for name in batch
                                                for cve in pending_repo_cves.get(name.lower(), set())
                                                if int(cve.split("-")[1]) in target_years)
                            unavailable_names.update(batch)
                            if any(name.lower() in created_repo_cves for name in batch):
                                created_failed = True
                            if any(name.lower() in pushed_repo_cves for name in batch):
                                pushed_failed = True
                            if any(name.lower() in description_repo_cves for name in batch):
                                description_failed = True
                            readme_failed_windows.update(index for name in batch
                                                         for index in readme_repo_windows.get(name.lower(), set()))
                            continue
                        for pending in futures:
                            pending.cancel()
                        raise RuntimeError(f"README batch starting with {batch[0]} failed: {exc}") from exc
                    existing_names.update(existing)
                    for full_name in deferred_names:
                        unavailable_names.add(full_name)
                        lower_name = full_name.lower()
                        failed_years.update(searched_repo_years.get(lower_name, set()) & set(target_years))
                        failed_years.update(int(cve.split("-")[1]) for cve in pending_repo_cves.get(lower_name, set())
                                            if int(cve.split("-")[1]) in target_years)
                        created_failed = created_failed or lower_name in created_repo_cves
                        pushed_failed = pushed_failed or lower_name in pushed_repo_cves
                        description_failed = description_failed or lower_name in description_repo_cves
                        readme_failed_windows.update(readme_repo_windows.get(lower_name, set()))
                    for full_name, problem in hydration_errors.items():
                        if failures is None:
                            raise RuntimeError(problem)
                        failures.append(problem)
                        unavailable_names.add(full_name)
                        lower_name = full_name.lower()
                        failed_years.update(searched_repo_years.get(lower_name, set()) & set(target_years))
                        failed_years.update(int(cve.split("-")[1]) for cve in pending_repo_cves.get(lower_name, set())
                                            if int(cve.split("-")[1]) in target_years)
                        created_failed = created_failed or lower_name in created_repo_cves
                        pushed_failed = pushed_failed or lower_name in pushed_repo_cves
                        description_failed = description_failed or lower_name in description_repo_cves
                        readme_failed_windows.update(readme_repo_windows.get(lower_name, set()))
                    for full_name, text in readmes.items():
                        repositories[full_name]["readmeMd"] = {"text": text}
                    for full_name, entries in roots.items():
                        repositories[full_name]["root"] = {"entries": entries}
                    for full_name, revision in revisions.items():
                        repositories[full_name]["defaultBranchRef"] = (
                            {"target": {"oid": revision}} if revision else None)
                    completed += len(roots)
                    if len(roots) and completed % 500 < len(roots):
                        print(f"Fetched README data for {completed} of {len(names)} repositories")
                submit_batches()
            for batch in batches[next_batch:]:
                unavailable_names.update(batch)
                failed_years.update(year for name in batch
                                    for year in searched_repo_years.get(name.lower(), set())
                                    if year in target_years)
                failed_years.update(int(cve.split("-")[1]) for name in batch
                                    for cve in pending_repo_cves.get(name.lower(), set())
                                    if int(cve.split("-")[1]) in target_years)
                if any(name.lower() in created_repo_cves for name in batch):
                    created_failed = True
                if any(name.lower() in pushed_repo_cves for name in batch):
                    pushed_failed = True
                if any(name.lower() in description_repo_cves for name in batch):
                    description_failed = True
                readme_failed_windows.update(index for name in batch
                                             for index in readme_repo_windows.get(name.lower(), set()))
            if next_batch < len(batches):
                print(f"README hydration deferred {sum(map(len, batches[next_batch:]))} repositories")

        removed = set(phase_names) - existing_names - unavailable_names
        for full_name in removed | unavailable_names:
            del repositories[full_name]
        if removed:
            print(f"Discarded {len(removed)} repositories removed during discovery")
            if any(name.lower() in description_repo_cves for name in removed):
                description_failed = True

        pending_order = {name: index for index, name in enumerate(pending_names)}
        for repo in sorted((repositories[name] for name in phase_names if name in repositories),
                           key=lambda r: ((readme_lane.get(str(r.get("nameWithOwner", "")).lower(), 1),
                                           readme_priority_order.get(str(r.get("nameWithOwner", "")).lower(), 10**9))
                                          if readme_only else
                                          pending_order.get(str(r.get("nameWithOwner", "")).lower(), len(pending_order)))):
            repo_name = str(repo.get("nameWithOwner") or "").lower()
            if client.stopped:
                failed_years.update(searched_repo_years.get(repo_name, set()) & set(target_years))
                created_failed = created_failed or repo_name in created_repo_cves
                pushed_failed = pushed_failed or repo_name in pushed_repo_cves
                description_failed = description_failed or repo_name in description_repo_cves
                readme_failed_windows.update(readme_repo_windows.get(repo_name, set()))
                continue
            if readme_tree_deadline is not None and time.monotonic() >= readme_tree_deadline:
                readme_failed_windows.update(readme_repo_windows.get(repo_name, set()))
                continue
            prior_tree_progress = (readme_tree_progress.get(repo_name)
                                   if readme_tree_progress is not None else None)
            prior_pending_rows = {pair: row.copy() for pair, row in description_pending_rows.items()
                                  if pair[1] == repo_name}
            try:
                if repo_name in readme_repo_windows:
                    old_readme_cves = {cve for cve in extract_cves(readme_text(repo))
                                       if int(cve.split("-")[1]) <= end.year - 2}
                    root_cve_dirs = {
                        cve for entry in ((repo.get("root") or {}).get("entries") or [])
                        if entry.get("type") == "tree"
                        for cve in extract_cves(normalise_identity(str(entry.get("name") or "")))
                        if cve in old_readme_cves
                    }
                    repo["_readme_cve_dirs"] = root_cve_dirs
                    if not root_cve_dirs and readme_tree_progress is not None:
                        readme_tree_progress.pop(repo_name, None)
                    repo["_readme_nested_source_cves"] = (
                        readme_nested_source_cves(repo, client.headers,
                                                 deadline=readme_tree_deadline,
                                                 allowed_cves=old_readme_cves, progress=readme_tree_progress,
                                                 keep_progress=readme_only)
                        if root_cve_dirs else set())
                    readme_repo_cves[repo_name] = readme_old_cve_candidates(repo, end.year - 2)
                    if readme_tree_deadline is not None and time.monotonic() >= readme_tree_deadline:
                        raise ReadmeBudgetExhausted("README classification time budget reached")
                    for pair in list(description_pending_rows):
                        if pair[1] == repo_name and pair[0] in root_cve_dirs \
                                and pair[0] not in readme_repo_cves[repo_name]:
                            description_pending_rows.pop(pair)
                extra_cves = (created_repo_cves.get(repo_name, set()) | pushed_repo_cves.get(repo_name, set())
                              | description_repo_cves.get(repo_name, set()) | readme_repo_cves.get(repo_name, set())
                              | pending_repo_cves.get(repo_name, set()))
                repo_years = sorted(set(target_years) | {int(cve.split("-")[1]) for cve in extra_cves})
                wanted = {c for c in (source_artifacts.identity_cves(str(repo.get("nameWithOwner") or ""))
                                    | source_artifacts.reviewed_cves(str(repo.get("nameWithOwner") or "")))
                          if int(c.split("-")[1]) in repo_years and (not cve_filter or c in cve_filter)}
                if repo_name in description_repo_cves:
                    wanted &= description_repo_cves[repo_name]
                if repo_name in description_repo_cves and not source_artifacts.repository_revision(repo):
                    commit = http_json(f"https://api.github.com/repos/{quote(repo_name, safe='/')}/commits/HEAD",
                                       headers=client.headers)
                    revision = str(commit.get("sha") or "") if isinstance(commit, dict) else ""
                    if not source_artifacts.valid_revision(revision):
                        raise RuntimeError(f"GitHub repository HEAD is unavailable for {repo_name}")
                    repo["defaultBranchRef"] = {"target": {"oid": revision}}
                attach_source_artifacts(repo, client.headers, blacklist, cves=wanted, persist=artifact_cache_write)
                collected: set[str] = set()
                for year in repo_years:
                    collected.update(collect(repo, year, extra_cves if year not in target_years else None))
                if repo_name in description_repo_cves:
                    revision = source_artifacts.repository_revision(repo)
                    if not source_artifacts.valid_revision(revision):
                        raise RuntimeError(f"GitHub repository HEAD is unavailable for {repo_name}")
                    excluded = source_artifacts.excluded_cves(repo_name, revision)
                    for cve in excluded:
                        description_pending_rows.pop((cve, repo_name), None)
                    unresolved = description_repo_cves[repo_name] - collected - excluded
                    new_rows = {(cve, repo_name) for cve in unresolved
                                if description_candidate_plausible(repo, cve)}
                    for cve in collected:
                        description_pending_rows.pop((cve, repo_name), None)
                    for cve, name in sorted(new_rows):
                        description_pending_rows[(cve, name)] = {
                            "cve": cve, "repository": str(repo.get("nameWithOwner")), "revision": revision,
                        }
                    description_success_keys.update(description_repo_keys[repo_name])
                if readme_repo_cves.get(repo_name):
                    revision = source_artifacts.repository_revision(repo)
                    if not source_artifacts.valid_revision(revision):
                        commit = http_json(f"https://api.github.com/repos/{quote(repo_name, safe='/')}/commits/HEAD",
                                           headers=client.headers)
                        revision = str(commit.get("sha") or "") if isinstance(commit, dict) else ""
                        if not source_artifacts.valid_revision(revision):
                            raise RuntimeError(f"GitHub repository HEAD is unavailable for {repo_name}")
                        repo["revision"] = revision
                    excluded = source_artifacts.excluded_cves(repo_name, revision)
                    for cve in collected | excluded:
                        description_pending_rows.pop((cve, repo_name), None)
                    unresolved = readme_repo_cves[repo_name] - collected - excluded
                    source_paths = readme_source_path_cves(repo)
                    new_rows = {(cve, repo_name) for cve in unresolved
                                if cve in source_paths or description_candidate_plausible(repo, cve)}
                    for cve, name in sorted(new_rows):
                        description_pending_rows[(cve, name)] = {
                            "cve": cve, "repository": str(repo.get("nameWithOwner")), "revision": revision,
                        }
                if readme_only:
                    if readme_tree_deadline is not None and time.monotonic() >= readme_tree_deadline:
                        raise ReadmeBudgetExhausted("README classification time budget reached")
                    if readme_tree_progress is not None:
                        readme_tree_progress.pop(repo_name, None)
                    if readme_processed is not None:
                        readme_processed.add(readme_repo_keys[repo_name])
                if readme_only and repo_name in pending_readme_names:
                    replayed_at = (readme_scan_end or datetime.now(timezone.utc)).isoformat()
                    for (_, name), row in description_pending_rows.items():
                        if name == repo_name:
                            row["last_replayed_at"] = replayed_at
                if repo_name in pushed_repo_cves:
                    pushed_success_keys.update(pushed_repo_keys[repo_name])
            except (RuntimeError, error.URLError, TimeoutError, http.client.HTTPException) as exc:
                for pair in list(description_pending_rows):
                    if pair[1] == repo_name:
                        description_pending_rows.pop(pair)
                description_pending_rows.update(prior_pending_rows)
                if (prior_tree_progress is not None and readme_tree_progress is not None
                        and repo_name not in readme_tree_progress):
                    readme_tree_progress[repo_name] = prior_tree_progress
                if failures is None:
                    raise
                if not isinstance(exc, ReadmeBudgetExhausted):
                    failures.append(f"Repository evidence for {repo.get('nameWithOwner')}: {exc}")
                if github_request_blocked(exc):
                    client.stopped = True
                failed_years.update(searched_repo_years.get(repo_name, set()) & set(target_years))
                failed_years.update(int(cve.split("-")[1]) for cve in pending_repo_cves.get(repo_name, set())
                                    if int(cve.split("-")[1]) in target_years)
                if repo_name in created_repo_cves:
                    created_failed = True
                if repo_name in pushed_repo_cves:
                    pushed_failed = True
                if repo_name in description_repo_cves:
                    description_failed = True
                readme_failed_windows.update(readme_repo_windows.get(repo_name, set()))
                continue
    if readme_only:
        process_phase([name for name in repositories if readme_lane.get(name.lower(), 1) == 0])
        refresh_missing_repositories()
        process_phase([name for name in repositories if readme_lane.get(name.lower(), 1) != 0])
    else:
        refresh_missing_repositories()
        process_phase(list(repositories))

    if created_repo_cves and artifact_cache_write:
        present_created = {name.lower() for name in repositories if name.lower() in created_repo_cves}
        reviewed = {cve for name in present_created for cve in source_artifacts.reviewed_cves(name)}
        if reviewed:
            pending = source_artifacts.pending_reviewed_names(
                limit=len(source_artifacts.load_reviews()), cves=reviewed, blacklist=blacklist)
            if any(name.lower() in present_created for name in pending):
                created_failed = True
    if pushed_repo_cves and artifact_cache_write:
        present_pushed = {name.lower() for name in repositories if name.lower() in pushed_repo_cves}
        reviewed = {cve for name in present_pushed for cve in source_artifacts.reviewed_cves(name)}
        if reviewed:
            pending = source_artifacts.pending_reviewed_names(
                limit=len(source_artifacts.load_reviews()), cves=reviewed, blacklist=blacklist)
            deferred = {name.lower() for name in pending} & present_pushed
            if deferred:
                pushed_failed = True
                for name in deferred:
                    pushed_success_keys.difference_update(pushed_repo_keys[name])
    if description_repo_cves and artifact_cache_write:
        present_description = {name.lower() for name in repositories if name.lower() in description_repo_cves}
        reviewed = {cve for name in present_description for cve in source_artifacts.reviewed_cves(name)}
        if reviewed:
            pending = source_artifacts.pending_reviewed_names(
                limit=len(source_artifacts.load_reviews()), cves=reviewed, blacklist=blacklist)
            deferred = {name.lower() for name in pending} & present_description
            if deferred:
                description_failed = True
                for name in deferred:
                    description_success_keys.difference_update(description_repo_keys[name])
    # Reviewed source scans have a durable replay queue of their own. A
    # deferred review must not keep an otherwise inspected README hour frozen.
    if completed_years is not None:
        completed_years.update(set(target_years) - failed_years)
    if completed_created is not None and created_scan_end is not None and not created_failed:
        completed_created.append(created_scan_end)
    if pushed_processed is not None:
        pushed_processed.update(pushed_success_keys)
    if pushed_scan_end is not None and not pushed_failed and not pushed_capped:
        if completed_pushed is not None:
            completed_pushed.append(pushed_scan_end)
    if description_processed is not None:
        description_processed.update(description_success_keys)
    if description_scan_end is not None and not description_failed and not description_capped:
        if completed_description is not None:
            completed_description.append(description_scan_end)
    if completed_readme is not None:
        for index, bucket_end in enumerate(readme_backlog_ends):
            if index in readme_failed_windows:
                break
            completed_readme.append(bucket_end)
    if (completed_readme_current is not None and readme_scan_end is not None
            and readme_current_index is not None and readme_current_index not in readme_failed_windows):
        completed_readme_current.append(readme_scan_end)
    return discovered


def discover_github_descriptions(token: str, **kwargs: Any) -> dict[str, list[str]]:
    """Run the bounded description lane after the primary discovery result is safe."""
    return discover_github_pocs(token, years=[], backfill=False, cve_filter=set(),
                                include_descriptions=True, **kwargs)



def attach_source_artifacts(
    repo: dict[str, Any], headers: dict[str, str], blacklist: Collection[str],
    *, cves: set[str] | None = None, persist: bool = True,
    should_stop: Callable[[], bool] | None = None,
) -> None:
    """Add locally verified nested evidence without weakening the ordinary gate."""
    name = str(repo.get("nameWithOwner") or "")
    if not name or repo.get("isFork") or repository_is_nonpublic(repo) or is_blacklisted_repo(name, blacklist):
        return
    if "defaultBranchRef" in repo and repo["defaultBranchRef"] is None:
        return
    known = source_artifacts.reviewed_cves(name)
    # Unreviewed bytes cannot pass the same-repository approval registry.
    # Do not spend the Actions REST quota harvesting candidates here.
    wanted = known if cves is None else known & cves
    if not wanted:
        return
    def fetch(url: str, **kwargs: Any) -> Any:
        return (http_json(url, **kwargs) if should_stop is None
                else http_json(url, should_stop=should_stop, **kwargs))
    repo["_source_artifacts"] = source_artifacts.inspect_repository(
        # A caller selecting one CVE (such as Trending) must not overwrite
        # unfinished inspection of the other reviewed CVEs in this repository.
        repo, known, readme_text(repo), fetch, headers, persist=persist,
        budget=source_artifacts.automatic_budget(),
    )


def cna_container(record: dict[str, Any]) -> dict[str, Any]:
    return (record.get("containers") or {}).get("cna") or {}


def record_is_published(record: dict[str, Any]) -> bool:
    return str((record.get("cveMetadata") or {}).get("state") or "").upper() == "PUBLISHED"


def record_cve_id(record: dict[str, Any]) -> str:
    return str((record.get("cveMetadata") or {}).get("cveId") or "").upper()


def english_description(container: dict[str, Any]) -> str:
    descriptions = container.get("descriptions") or []
    for item in descriptions:
        if str(item.get("lang") or "").lower().startswith("en") and item.get("value"):
            return str(item["value"]).strip()
    for item in descriptions:
        if item.get("value"):
            return str(item["value"]).strip()
    return ""


def details_from_record(record: dict[str, Any]) -> CVEDetails | None:
    if not record_is_published(record):
        return None
    cna = cna_container(record)
    description = english_description(cna)
    if not description:
        return None

    products: list[str] = []
    versions: list[str] = []
    vendors: list[str] = []
    for affected in cna.get("affected") or []:
        # CNA product entries also describe unaffected products. Exclude one
        # only when the default and every version/change explicitly agree;
        # missing or unknown statuses are not evidence that it is unaffected.
        version_rows = affected.get("versions") or []
        statuses = [str(affected.get("defaultStatus") or "").strip().lower()]
        for version in version_rows:
            statuses.append(str(version.get("status") or "").strip().lower())
            statuses.extend(
                str(change.get("status") or "").strip().lower()
                for change in version.get("changes") or []
            )
        if all(status == "unaffected" for status in statuses):
            continue
        vendor = str(affected.get("vendor") or "").strip()
        if vendor and vendor.lower() not in ("n/a", "unknown"):
            vendors.append(vendor)
        for field in ("product", "packageName"):
            product = str(affected.get(field) or "").strip()
            if product and product.lower() not in {"n/a", "unknown"}:
                products.append(product)
                break
        for version in version_rows:
            status = str(version.get("status") or "affected").lower()
            value = str(version.get("version") or "").strip()
            if status == "affected" and value:
                versions.append(value)

    vulnerabilities: list[str] = []
    for problem in cna.get("problemTypes") or []:
        for item in problem.get("descriptions") or []:
            value = item.get("description") or item.get("cweId")
            if value:
                vulnerabilities.append(str(value).strip())

    return CVEDetails(
        description=description,
        products=stable_unique(products),
        versions=stable_unique(versions),
        vulnerabilities=stable_unique(vulnerabilities),
        title=" ".join(str(cna.get("title") or "").split()),
        vendors=stable_unique(vendors),
    )


def reference_is_poc(
    reference: dict[str, Any],
    blacklist: Collection[str],
    cve_id: str = "",
    advisories: Collection[str] | None = None,
    trust_exploit_tag: bool = True,
    products: Collection[str] = (),
) -> bool:
    url = str(reference.get("url") or "").strip()
    if not url.startswith(("http://", "https://")):
        return False
    from sync_reference_pocs import load_exclusions
    if (cve_id, poc_link_key(url)) in load_exclusions():
        return False
    if is_advisory(url, ADVISORY_HOSTS if advisories is None else advisories):
        return False
    repo = github_repo_from_url(url)
    if repo and (
        is_blacklisted_repo(repo, blacklist)
        or github_url_is_profile_root(url)
        or (cve_id and github_url_is_ambiguous_root(url, cve_id))
    ):
        return False
    tags = [str(tag).lower().replace("-", " ") for tag in reference.get("tags") or []]
    if "not applicable" in tags:
        return False
    if trust_exploit_tag and any("exploit" in tag for tag in tags):
        return True
    if "patch" in tags:
        return False
    evidence = " ".join(
        [url, str(reference.get("name") or ""), *(tags if trust_exploit_tag else [])]
    )
    for product in products:
        if not POC_RE.search(product):
            continue
        parts = [part for part in re.split(r"[-_\s]+", product.strip()) if part]
        if len(parts) > 1:
            pattern = r"(?<!\w)" + r"[-_\s]+".join(map(re.escape, parts)) + r"(?!\w)"
            evidence = re.sub(pattern, " ", evidence, flags=re.IGNORECASE)
    return any(match.group().lower() not in {"exploitation", "payload"} for match in POC_RE.finditer(evidence)) or bool(
        CODE_FILE_RE.search(urlparse(url).path)
        and re.search(r"\bpayload\b", Path(urlparse(url).path).name, re.IGNORECASE)
    )


def poc_references(
    record: dict[str, Any],
    blacklist: Collection[str] | None = None,
) -> list[str]:
    cve_id = record_cve_id(record)
    if not cve_id or not record_is_published(record):
        return []
    blacklist = load_blacklist() if blacklist is None else blacklist
    containers = record.get("containers") or {}
    products = {
        value for affected in cna_container(record).get("affected") or []
        if isinstance(affected, dict)
        for value in (affected.get("product"), affected.get("packageName"))
        if isinstance(value, str)
    }
    candidates = [(cna_container(record), True)] + [
        (container, False)
        for container in containers.get("adp") or []
        if isinstance(container, dict)
    ]
    references: list[str] = []
    for container, trust_exploit_tag in candidates:
        for item in container.get("references") or []:
            url = str(item.get("url") or "").strip()
            if reference_is_poc(
                item,
                blacklist,
                cve_id,
                trust_exploit_tag=trust_exploit_tag,
                products=products,
            ):
                references.append(url)
    return stable_unique_poc_links(references)


def reference_url_is_live(url: str, timeout: int = 15) -> bool:
    import link_health
    return link_health.check_url(url, timeout) is not False


def filter_live_references(
    references: dict[str, list[str]],
    checker: Callable[[str], bool] | None = None,
) -> dict[str, list[str]]:
    checker = reference_url_is_live if checker is None else checker
    urls = stable_unique(url for values in references.values() for url in values)
    if not urls:
        return references
    dead: set[str] = set()
    with ThreadPoolExecutor(max_workers=min(8, len(urls))) as executor:
        futures = {executor.submit(checker, url): url for url in urls}
        for future in as_completed(futures):
            url = futures[future]
            try:
                if not future.result():
                    dead.add(url)
            except Exception:
                continue
    if dead:
        print(f"Discarded {len(dead)} confirmed unavailable references")
    return {
        cve_id: [url for url in urls_for_cve if url not in dead]
        for cve_id, urls_for_cve in references.items()
        if any(url not in dead for url in urls_for_cve)
    }


def read_record(path: Path) -> dict[str, Any] | None:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return None


def load_backfill_records(
    cve_dir: Path,
    year: int,
    cve_filter: set[str],
) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]], dict[str, Path]]:
    records: dict[str, dict[str, Any]] = {}
    references: dict[str, list[str]] = {}
    paths: dict[str, Path] = {}
    blacklist = load_blacklist()

    for path in sorted(cve_dir.rglob("CVE-*.json")):
        cve_id = path.stem.upper()
        if not is_valid_cve(cve_id) or int(cve_id.split("-")[1]) != year:
            continue
        if cve_filter and cve_id not in cve_filter:
            continue
        paths[cve_id] = path
        record = read_record(path)
        if not record or not record_is_published(record):
            continue
        selected = poc_references(record, blacklist)
        if selected:
            records[cve_id] = record
            references[cve_id] = selected
    return records, references, paths


def load_state(path: Path | None = None, *, allow_missing: bool = False) -> str | None:
    path = path or STATE_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        if allow_missing:
            return None
        raise RuntimeError("Missing CVE delta checkpoint; use --bootstrap-delta explicitly to start from retained history") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Unreadable or corrupt CVE delta checkpoint: {path}") from exc
    value = data.get("cvelist_fetch_time") if isinstance(data, dict) else None
    if not isinstance(value, str) or not value.strip():
        raise RuntimeError(f"Invalid CVE delta checkpoint: {path}")
    parse_delta_time(value)
    return value


def parse_delta_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RuntimeError(f"Invalid CVE delta timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def delta_changes(last_fetch_time: str | None, *, bootstrap: bool = False) -> tuple[dict[str, str], str]:
    if not last_fetch_time and not bootstrap:
        raise RuntimeError("CVE delta discovery requires a checkpoint or explicit bootstrap")
    log = http_json(CVELIST_DELTA_LOG_URL)
    if not isinstance(log, list) or not log:
        raise RuntimeError("CVE List V5 delta log is empty")
    times = [parse_delta_time(str(batch.get("fetchTime") or "")) for batch in log]
    if times != sorted(times, reverse=True):
        raise RuntimeError("CVE List V5 delta log is not ordered newest first")
    if last_fetch_time and parse_delta_time(last_fetch_time) < times[-1]:
        raise RuntimeError(
            f"CVE List V5 delta retention gap: checkpoint {last_fetch_time} precedes "
            f"oldest retained batch {log[-1]['fetchTime']}. "
            "Recover with --catch-up-dir pointing to a complete pinned CVE List V5 snapshot."
        )
    newest = str(log[0].get("fetchTime") or "")
    selected: list[dict[str, Any]] = []
    for batch in log:
        fetch_time = str(batch.get("fetchTime") or "")
        if last_fetch_time and parse_delta_time(fetch_time) <= parse_delta_time(last_fetch_time):
            break
        selected.append(batch)

    changes: dict[str, str] = {}
    for batch in reversed(selected):
        for group in ("new", "updated"):
            for item in batch.get(group) or []:
                cve_id = str(item.get("cveId") or "").upper()
                url = str(item.get("githubLink") or "")
                if is_valid_cve(cve_id) and url:
                    changes[cve_id] = url
    print(f"CVE List V5: {len(selected)} delta batches, {len(changes)} changed CVEs")
    return changes, newest


def catch_up_snapshot_files(snapshot: Path) -> tuple[str, dict[str, str], str]:
    """Use the committed tree as the completeness manifest, never a file count."""
    def git(*arguments: str) -> bytes:
        try:
            return subprocess.run(["git", "-C", str(snapshot), *arguments], check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        except (OSError, subprocess.CalledProcessError) as exc:
            raise RuntimeError("Catch-up requires a pinned CVE List V5 Git checkout; extracted directories lack a trusted completeness manifest") from exc

    if Path(git("rev-parse", "--show-toplevel").decode().strip()).resolve() != snapshot.resolve():
        raise RuntimeError("--catch-up-dir must point to the CVE List V5 Git checkout root")
    revision = git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    algorithm = git("rev-parse", "--show-object-format").decode().strip()
    if algorithm not in {"sha1", "sha256"}:
        raise RuntimeError("Unsupported CVE snapshot object format")
    files = {}
    for entry in git("ls-tree", "-rz", "--full-tree", revision, "--", "cves").split(b"\0"):
        if not entry:
            continue
        metadata, raw_path = entry.split(b"\t", 1)
        path = raw_path.decode("utf-8")
        if path != "cves/deltaLog.json" and not re.fullmatch(r"cves/[12][0-9]{3}/[^/]+/CVE-[0-9]{4}-[0-9]{4,}\.json", path):
            continue
        mode, kind, oid = metadata.decode().split()
        if kind != "blob" or mode not in {"100644", "100755"}:
            raise RuntimeError(f"Invalid catch-up snapshot entry: {path}")
        files[path] = oid
    if "cves/deltaLog.json" not in files or len(files) < 2:
        raise RuntimeError("CVE List V5 HEAD must track deltaLog.json and CVE records")
    return revision, files, algorithm


def read_snapshot_json(path: Path, oid: str, algorithm: str) -> dict | list:
    try:
        if path.is_symlink():
            raise ValueError("symlink")
        raw = path.read_bytes()
        digest = hashlib.new(algorithm, f"blob {len(raw)}\0".encode() + raw).hexdigest()
        if digest != oid:
            raise ValueError("blob differs from pinned HEAD")
        return json.loads(raw)
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"Invalid catch-up snapshot file (missing, dirty or sparse): {path}") from exc


def load_catch_up_records(snapshot: Path) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]], str]:
    """Recover a retention gap from verified files in a pinned CVE List checkout."""
    revision, files, algorithm = catch_up_snapshot_files(snapshot)
    log = read_snapshot_json(snapshot / "cves/deltaLog.json", files["cves/deltaLog.json"], algorithm)
    if not isinstance(log, list) or not log:
        raise RuntimeError("Snapshot CVE delta log is empty")
    checkpoint = str(log[0].get("fetchTime") or "")
    snapshot_time = parse_delta_time(checkpoint)
    previous = load_state()
    if not previous:
        raise RuntimeError("Catch-up requires an existing CVE delta checkpoint")
    previous_time = parse_delta_time(previous)
    if snapshot_time <= previous_time:
        raise RuntimeError("Catch-up snapshot does not advance the existing CVE delta checkpoint")
    records: dict[str, dict[str, Any]] = {}
    references: dict[str, list[str]] = {}
    blacklist = load_blacklist()
    scanned = 0
    for relative, oid in files.items():
        if relative == "cves/deltaLog.json":
            continue
        path = snapshot / relative
        record = read_snapshot_json(path, oid, algorithm)
        if not isinstance(record, dict) or record_cve_id(record) != path.stem:
            raise RuntimeError(f"Invalid catch-up CVE record: {path}")
        scanned += 1
        meta = record.get("cveMetadata") or {}
        modified = str(meta.get("dateUpdated") or meta.get("datePublished") or "")
        if modified and parse_delta_time(modified) <= previous_time:
            continue
        state = str(meta.get("state") or "").upper()
        if state not in {"PUBLISHED", "REJECTED", "RESERVED"} or (state == "PUBLISHED" and details_from_record(record) is None):
            raise RuntimeError(f"Incomplete catch-up CVE record: {path}")
        cve_id = record_cve_id(record)
        records[cve_id] = record
        if selected := poc_references(record, blacklist):
            references[cve_id] = selected
    if not scanned:
        raise RuntimeError("Catch-up snapshot contains no CVE records")
    print(f"CVE List V5 catch-up ({revision[:12]}): {scanned} records scanned, {len(records)} changed since {previous}")
    return records, references, checkpoint


def fetch_cve_id_status(cve_id: str) -> dict[str, Any] | None:
    """A missing record can belong to a reserved, rejected, or unallocated ID."""
    try:
        identity = http_json(CVE_ID_API_URL.format(cve_id=cve_id))
    except error.HTTPError as exc:
        if exc.code != 404:
            raise
        identity = json.loads(exc.read())
        if identity.get("error") != "CVE_ID_NOT_FOUND":
            raise RuntimeError("Unrecognized CVE ID lookup response") from exc
        return {"cveMetadata": {"cveId": cve_id, "state": "ABSENT"}}
    if identity is None:
        return None
    if identity.get("cve_id") != cve_id or identity.get("state") not in {"RESERVED", "REJECTED", "PUBLISHED"}:
        raise RuntimeError("Incomplete or mismatched CVE ID status")
    if identity["state"] == "PUBLISHED":
        return None  # Record replication can lag the identifier's status.
    return {"cveMetadata": {"cveId": cve_id, "state": identity["state"]}}


def fetch_records(
    urls: dict[str, str], *, allow_not_found: bool, failures: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    def fetch(cve_id: str, url: str) -> tuple[str, dict[str, Any] | None]:
        result = http_json(url, allow_not_found=allow_not_found)
        if result is None and allow_not_found:
            return cve_id, fetch_cve_id_status(cve_id)
        if (
            not isinstance(result, dict)
            or record_cve_id(result) != cve_id
            or str((result.get("cveMetadata") or {}).get("state") or "").upper()
            not in {"PUBLISHED", "RESERVED", "REJECTED"}
            or (record_is_published(result) and details_from_record(result) is None)
        ):
            raise RuntimeError("Incomplete or mismatched CVE record")
        return cve_id, result

    with ThreadPoolExecutor(max_workers=12) as executor:
        futures = {executor.submit(fetch, cve_id, url): cve_id for cve_id, url in urls.items()}
        for future in as_completed(futures):
            cve_id = futures[future]
            try:
                fetched_cve, record = future.result()
            except Exception as exc:
                errors.append(f"{cve_id}: {exc}")
                continue
            if record:
                records[fetched_cve] = record

    if errors:
        if failures is None:
            raise RuntimeError("Failed to fetch CVE records: " + "; ".join(errors[:10]))
        failures.extend(errors)
    return records


def load_incremental_records(
    cve_filter: set[str],
    *, bootstrap: bool = False,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]], str]:
    checkpoint = load_state(allow_missing=bootstrap)
    if bootstrap and checkpoint:
        raise RuntimeError("--bootstrap-delta requires a missing checkpoint; existing state cannot be reset")
    changes, newest = delta_changes(checkpoint, bootstrap=bootstrap)
    if cve_filter:
        changes = {cve_id: url for cve_id, url in changes.items() if cve_id in cve_filter}
    records = fetch_records(changes, allow_not_found=False) if changes else {}
    blacklist = load_blacklist()
    references = {
        cve_id: selected
        for cve_id, record in records.items()
        if (selected := poc_references(record, blacklist))
    }
    return records, references, newest


def fetch_missing_records(
    cve_ids: Iterable[str],
    records: dict[str, dict[str, Any]],
    *, failures: list[str] | None = None,
) -> None:
    urls = {
        cve_id: CVE_API_URL.format(cve_id=cve_id)
        for cve_id in cve_ids
        if cve_id not in records
    }
    if urls:
        records.update(fetch_records(urls, allow_not_found=True, failures=failures))


def record_dates(records: dict[str, dict[str, Any]], *, dry_run: bool) -> int:
    """Keep cve_dates.json current from the records this run already fetched.

    The file was seeded from the CVE Program's daily 590 MB release; every
    record the delta log hands us afterwards carries its own dates, so the
    archive never has to be downloaded again.
    """
    try:
        stored = json.loads(DATES_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        stored = {}
    changed = 0
    for cve_id, record in records.items():
        meta = record.get("cveMetadata") or {}
        published = str(meta.get("datePublished") or "")[:10]
        modified = str(meta.get("dateUpdated") or meta.get("dateReserved") or "")[:10]
        if not published and not modified:
            continue
        value = [published, modified]
        if stored.get(cve_id) != value:
            stored[cve_id] = value
            changed += 1
    if changed and not dry_run:
        DATES_FILE.write_text(
            json.dumps(stored, separators=(",", ":"), sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return changed


def cvelist_record_path(cvelist_dir: Path, cve_id: str) -> Path:
    """Resolve one CVE List V5 record without scanning the full corpus."""
    base = cvelist_dir / "cves" if (cvelist_dir / "cves").is_dir() else cvelist_dir
    _, year, number = cve_id.split("-", 2)
    bucket = f"{int(number) // 1000}xxx"
    return base / year / bucket / f"{cve_id}.json"


def load_record_state(path: Path | None = None) -> dict[str, dict[str, str]]:
    path = path or RECORD_STATE_FILE
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def retry_record(entry: dict[str, str], now: datetime) -> bool:
    if str(entry.get("status") or "").upper() == "REJECTED":
        return False
    try:
        checked = datetime.fromisoformat(str(entry.get("checked") or "").replace("Z", "+00:00"))
    except ValueError:
        return True
    if checked.tzinfo is None:
        checked = checked.replace(tzinfo=timezone.utc)
    interval = timedelta(days=1) if entry.get("status") == "ABSENT" else RECORD_RETRY_INTERVAL
    return now - checked >= interval


def markdown_record_status(text: str) -> str:
    match = RECORD_STATUS_RE.search(text.split("### Description", 1)[0])
    return match.group(1) if match else "PUBLISHED"


def pending_details(status: str = "UNAVAILABLE") -> CVEDetails:
    return CVEDetails(PENDING_DESCRIPTION, [], [], [], record_status=status)


def mark_rejected(path: Path, *, dry_run: bool, status: str = "REJECTED") -> None:
    if not path.exists() or dry_run:
        return
    with path.open("r", encoding="utf-8", newline="") as handle:
        text = handle.read()
    if markdown_record_status(text) != status:
        newline = "\r\n" if "\r\n" in text else "\n"
        text = RECORD_STATUS_RE.sub("", text).lstrip("\r\n")
        with path.open("w", encoding="utf-8", newline="") as handle:
            handle.write(f"<!-- CVE record: {status} -->" + newline + text)


def ensure_cve_entries(
    cve_ids: Iterable[str],
    *,
    dry_run: bool,
    cvelist_dir: Path | None = None,
    records: dict[str, dict[str, Any]] | None = None,
    fetch_missing: bool = True,
    failures: list[str] | None = None,
) -> tuple[set[str], set[str]]:
    """Publish source CVEs immediately and enrich pending records when due.

    A local CVE List checkout is the efficient path for a large backfill. The
    normal scheduled jobs ask the CVE Services API only for new gaps.
    """
    wanted = {cve_id.upper() for cve_id in cve_ids if is_valid_cve(cve_id.upper())}
    state = load_record_state()
    records = records if records is not None else {}
    for cve_id in list(state):
        path = CVES / cve_id.split("-")[1] / f"{cve_id}.md"
        if path.exists() and markdown_record_status(path.read_text(encoding="utf-8")) == "PUBLISHED":
            state.pop(cve_id)
    if not wanted:
        if not dry_run and RECORD_STATE_FILE.exists():
            RECORD_STATE_FILE.write_text(
                json.dumps(state, separators=(",", ":"), sort_keys=True) + "\n",
                encoding="utf-8",
            )
        return set(), set()
    if cvelist_dir is not None and not cvelist_dir.is_dir():
        raise ValueError(f"CVE List directory does not exist: {cvelist_dir}")

    now = datetime.now(timezone.utc)
    try:
        stored_dates = json.loads(DATES_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        stored_dates = {}
    needed = {
        cve_id for cve_id in wanted
        if cve_id in state or not (CVES / cve_id.split("-")[1] / f"{cve_id}.md").exists()
        or markdown_record_status((CVES / cve_id.split("-")[1] / f"{cve_id}.md").read_text(encoding="utf-8")) != "PUBLISHED"
        or not (stored_dates.get(cve_id) or [""])[0]
    }
    due = needed if cvelist_dir is not None else {
        cve_id for cve_id in needed if retry_record(state.get(cve_id, {}), now)
    }
    if cvelist_dir is not None:
        for cve_id in sorted(due):
            path = cvelist_record_path(cvelist_dir, cve_id)
            if record := read_record(path):
                records[cve_id] = record

    errors = failures if failures is not None else []
    if fetch_missing:
        fetch_missing_records(due, records, failures=errors)
    if failures is None:
        for failure in errors:
            print(f"CVE metadata deferred: {failure}")
    created: set[str] = set()
    unavailable: set[str] = set()
    kev = load_kev()
    for cve_id in sorted(wanted):
        record = records.get(cve_id) or {}
        path = CVES / cve_id.split("-")[1] / f"{cve_id}.md"
        existing_status = markdown_record_status(path.read_text(encoding="utf-8")) if path.exists() else "UNAVAILABLE"
        status = str((record.get("cveMetadata") or {}).get("state")
                     or state.get(cve_id, {}).get("status") or existing_status).upper()
        details = details_from_record(record)
        if status in {"REJECTED", "ABSENT"}:
            unavailable.add(cve_id)
            mark_rejected(path, dry_run=dry_run, status=status)
        elif not path.exists():
            if not dry_run:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(build_markdown(cve_id, details or pending_details(status), [], [], kev), encoding="utf-8")
            created.add(cve_id)
        elif details:
            refresh_record_header(path, details, kev, dry_run=dry_run)
        elif existing_status in {"ABSENT", "REJECTED"}:
            refresh_record_header(path, pending_details(status), kev, dry_run=dry_run)
        elif cve_id not in needed:
            continue
        if details:
            state.pop(cve_id, None)
        else:
            previous = state.get(cve_id, {})
            state[cve_id] = {"status": status, "checked": now.isoformat()
                             if (fetch_missing and cve_id in due) or cve_id in records else previous.get("checked", "")}

    record_dates(records, dry_run=dry_run)
    from sync_cve_metadata import record_metrics
    record_metrics({cve: record for cve, record in records.items() if cve in wanted},
                   dry_run=dry_run, output=INDEX / "metadata")
    if not dry_run:
        RECORD_STATE_FILE.write_text(
            json.dumps(state, separators=(",", ":"), sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return created, unavailable


def load_kev(path: Path = KEV_FILE) -> dict[str, list]:
    """CISA's known-exploited catalogue, as refreshed by the weekly audit."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def kev_badge(cve_id: str, kev: dict[str, list]) -> str:
    """The one badge that says an attacker is using this today."""
    entry = kev.get(cve_id.upper())
    if not entry:
        return ""
    ransomware = len(entry) > 1 and entry[1]
    return badge("CISA KEV", "Known Exploited · Ransomware" if ransomware else "Known Exploited", "red")


def badge(label: str, message: str, color: str) -> str:
    return (
        "![](https://img.shields.io/static/v1?"
        f"label={quote(label, safe='')}&message={quote(message, safe='')}&color={color})"
    )


def record_preamble(cve_id: str, details: CVEDetails, kev: dict[str, list] | None = None) -> list[str]:
    """Everything above the description: the heading, the record's own title
    in bold, and one badge per vendor, product, version and weakness.

    The title and the vendor are what people search for and what the
    description often never names: "PAN-OS: OS Command Injection in
    GlobalProtect" says more than a paragraph that opens with "A command
    injection as a result of arbitrary file creation".
    """
    lines = [f"### [{cve_id}](https://www.cve.org/CVERecord?id={cve_id})"]
    if details.record_status != "PUBLISHED":
        lines.insert(0, f"<!-- CVE record: {details.record_status} -->")
    if details.title:
        lines.append(f"**{details.title}**")
    products = details.products or ["n/a"]
    versions = details.versions or ["n/a"]
    vulnerabilities = details.vulnerabilities or ["n/a"]
    version_color = "brightgreen" if details.versions else "blue"
    vuln_color = "brightgreen" if details.vulnerabilities else "blue"
    lines.extend(badge("Vendor", value, "blue") for value in details.vendors)
    lines.extend(badge("Product", value, "blue") for value in products)
    lines.extend(badge("Version", value, version_color) for value in versions)
    lines.extend(badge("Vulnerability", value, vuln_color) for value in vulnerabilities)
    known_exploited = kev_badge(cve_id, kev or {})
    if known_exploited:
        lines.append(known_exploited)
    return lines


def refresh_record_header(path: Path, details: CVEDetails, kev: dict[str, list], *, dry_run: bool) -> bool:
    """Refresh official CVE metadata while preserving every PoC section."""
    with path.open("r", encoding="utf-8", newline="") as handle:
        text = handle.read()
    lines = text.splitlines(keepends=True)
    anchor = next((i for i, line in enumerate(lines) if line.rstrip("\r\n") == "### Description"), None)
    if anchor is None:
        return False
    end = max((i for i in range(anchor + 1, len(lines)) if lines[i].rstrip("\r\n") == "### POC"), default=None)
    if end is None:
        return False
    newline = "\r\n" if lines[anchor].endswith("\r\n") else "\n"
    description = [line.expandtabs(4).rstrip() for line in details.description.strip().splitlines()]
    updated = newline.join([*record_preamble(path.stem.upper(), details, kev), "", "### Description", "",
                            *description, "", ""]) + "".join(lines[end:])
    if updated == text:
        return False
    if not dry_run:
        with path.open("w", encoding="utf-8", newline="") as handle:
            handle.write(updated)
    return True


def refresh_record_headers(records: dict[str, dict[str, Any]], *, dry_run: bool) -> int:
    """Refresh the preamble of every existing record among those given."""
    kev = load_kev()
    refreshed = 0
    for cve_id, record in records.items():
        path = CVES / cve_id.split("-")[1] / f"{cve_id}.md"
        if not path.exists():
            continue
        status = str((record.get("cveMetadata") or {}).get("state") or "").upper()
        if status in {"REJECTED", "ABSENT"}:
            mark_rejected(path, dry_run=dry_run, status=status)
            continue
        details = details_from_record(record or {})
        if details is None:
            continue
        if refresh_record_header(path, details, kev, dry_run=dry_run):
            refreshed += 1
    from sync_cve_metadata import record_metrics
    record_metrics({cve: record for cve, record in records.items()
                    if (CVES / cve.split("-")[1] / f"{cve}.md").exists()},
                   dry_run=dry_run, output=INDEX / "metadata")
    return refreshed


def refresh_all_record_headers(cvelist_dir: Path, *, dry_run: bool) -> tuple[int, int]:
    """The one-off pass over every record, from a local CVE List checkout.

    Reads the records one at a time: the whole list is 330,000 JSON files and
    holding them all would need most of a gigabyte for nothing.
    """
    kev = load_kev()
    seen = refreshed = 0
    for path in sorted(CVES.glob("[12][0-9][0-9][0-9]/CVE-*.md")):
        cve_id = path.stem.upper()
        record = read_record(cvelist_record_path(cvelist_dir, cve_id))
        if not record:
            continue
        details = details_from_record(record)
        if details is None:
            continue
        seen += 1
        if refresh_record_header(path, details, kev, dry_run=dry_run):
            refreshed += 1
        if seen % 20000 == 0:
            print(f"{seen:,} records read, {refreshed:,} refreshed", flush=True)
    return seen, refreshed


def build_markdown(
    cve_id: str,
    details: CVEDetails,
    github_links: list[str],
    references: list[str],
    kev: dict[str, list] | None = None,
) -> str:
    github_links = stable_unique_poc_links(github_links)
    references = stable_unique_poc_links(references)
    description = "\n".join(
        line.expandtabs(4).rstrip() for line in details.description.strip().splitlines()
    )
    lines = record_preamble(cve_id, details, kev)
    lines.extend(["", "### Description", "", description, "", "### POC", "", "#### Reference"])
    lines.extend((f"- {url}" for url in references) if references else ["No PoCs from references."])
    lines.extend(["", "#### Github"])
    lines.extend((f"- {url}" for url in github_links) if github_links else ["No PoCs found on GitHub currently."])
    lines.append("")
    return "\n".join(lines)


def parse_section_links(block: str) -> list[str]:
    links: list[str] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("No PoCs"):
            continue
        if line.startswith("- "):
            line = line[2:].strip()
        if line.startswith(("http://", "https://")):
            links.append(line)
    return stable_unique(links)


def section_links(text: str, header: str) -> list[str]:
    pattern = re.compile(SECTION_RE_TEMPLATE.format(header=re.escape(header)), re.DOTALL)
    match = pattern.search(text, poc_section_start(text))
    return parse_section_links(match.group(2)) if match else []


def poc_section_start(text: str) -> int:
    return max((match.end() for match in re.finditer(r"(?m)^### POC\r?$", text)), default=0)


def merge_section(text: str, header: str, links: Iterable[str], empty_text: str) -> tuple[str, bool]:
    incoming = stable_unique_poc_links(links)
    if not incoming:
        return text, False
    pattern = re.compile(SECTION_RE_TEMPLATE.format(header=re.escape(header)), re.DOTALL)
    match = pattern.search(text, poc_section_start(text))
    if not match:
        return text, False
    existing = parse_section_links(match.group(2))
    combined = stable_unique_poc_links([*existing, *incoming])
    if combined == existing:
        return text, False
    return replace_section(text, header, combined, empty_text)


def replace_section(
    text: str,
    header: str,
    links: Iterable[str],
    empty_text: str,
) -> tuple[str, bool]:
    values = stable_unique_poc_links(links)
    pattern = re.compile(SECTION_RE_TEMPLATE.format(header=re.escape(header)), re.DOTALL)
    match = pattern.search(text, poc_section_start(text))
    if not match:
        return text, False
    newline = "\r\n" if "\r\n" in match.group(1) else "\n"
    replacement = newline.join(f"- {url}" for url in values) if values else empty_text
    body = match.group(2)
    trailing = body[len(body.rstrip()) :] or newline
    updated = text[: match.start(2)] + replacement + trailing + text[match.end(2) :]
    return updated, updated != text


def update_existing_markdown(
    path: Path,
    github_links: list[str],
    references: list[str],
    *,
    dry_run: bool,
) -> bool:
    with path.open("r", encoding="utf-8", newline="") as handle:
        original = handle.read()
    updated, reference_changed = merge_section(
        original,
        "#### Reference",
        references,
        "No PoCs from references.",
    )
    existing_github = section_links(updated, "#### Github")
    # Qualification is evidence the reference section alone may not carry.
    github_values = stable_unique_poc_links([*existing_github, *github_links])
    updated, github_changed = replace_section(
        updated,
        "#### Github",
        github_values,
        "No PoCs found on GitHub currently.",
    )
    if not (reference_changed or github_changed):
        return False
    if not updated.endswith(("\n", "\r")):
        updated += "\r\n" if "\r\n" in original else "\n"
    if not dry_run:
        with path.open("w", encoding="utf-8", newline="") as handle:
            handle.write(updated)
    return True


def sync_markdown(
    records: dict[str, dict[str, Any]],
    github: dict[str, list[str]],
    references: dict[str, list[str]],
    *,
    dry_run: bool,
) -> tuple[SyncStats, dict[str, list[str]], dict[str, list[str]]]:
    stats = SyncStats()
    kev = load_kev()
    accepted_github: dict[str, list[str]] = {}
    accepted_references: dict[str, list[str]] = {}
    record_states = load_record_state()
    candidate_rows = source_artifacts._load_candidates(source_artifacts.CANDIDATES)["repositories"]
    rejected_cves: set[str] = set()
    rejected_records = {cve_id for cve_id, record in records.items()
                        if str((record.get("cveMetadata") or {}).get("state") or "").upper() == "REJECTED"}
    rejected_records.update(cve_id for cve_id, row in record_states.items()
                            if str(row.get("status") or "").upper() == "REJECTED")
    cve_ids = sorted(set(github) | set(references) | rejected_records)

    for cve_id in cve_ids:
        if not is_valid_cve(cve_id):
            stats.skipped.append(f"{cve_id}: invalid CVE identifier")
            continue
        year = cve_id.split("-")[1]
        path = CVES / year / f"{cve_id}.md"
        github_links = [url for url in stable_unique(github.get(cve_id, []))
                        if not source_artifacts.excluded_link_cve(cve_id, url, candidates=candidate_rows)]
        reference_links = [url for url in stable_unique(references.get(cve_id, []))
                           if not source_artifacts.excluded_link_cve(cve_id, url, candidates=candidate_rows)]
        record = records.get(cve_id)

        status = str((record or {}).get("cveMetadata", {}).get("state")
                     or record_states.get(cve_id, {}).get("status") or "UNAVAILABLE").upper()
        if status in {"REJECTED", "ABSENT"}:
            mark_rejected(path, dry_run=dry_run, status=status)
            if status == "REJECTED":
                rejected_cves.add(cve_id)
            stats.skipped.append(f"{cve_id}: CVE is {status.lower()}")
            continue
        existing_status = markdown_record_status(path.read_text(encoding="utf-8")) if path.exists() else ""
        if existing_status in {"REJECTED", "ABSENT"}:
            if existing_status == "REJECTED":
                rejected_cves.add(cve_id)
            stats.skipped.append(f"{cve_id}: CVE is rejected or unallocated")
            continue

        if path.exists():
            if update_existing_markdown(
                path,
                github_links,
                reference_links,
                dry_run=dry_run,
            ):
                stats.updated.append(cve_id)
        else:
            details = details_from_record(record or {})
            if not details:
                status = str((record or {}).get("cveMetadata", {}).get("state") or "UNAVAILABLE").upper()
                details = pending_details(status)
            if not dry_run:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    build_markdown(cve_id, details, github_links, reference_links, kev),
                    encoding="utf-8",
                )
            stats.created.append(cve_id)

        accepted_github[cve_id] = github_links
        accepted_references[cve_id] = reference_links

    prune_rejected_inventory(rejected_cves, dry_run=dry_run)
    return stats, accepted_github, accepted_references


def prune_rejected_inventory(cves: set[str], *, dry_run: bool) -> None:
    """Remove rejected CVE rows once per inventory file, preserving other CVEs."""
    if not cves or dry_run:
        return
    for path in (GITHUB_LIST, REFERENCE_LIST, VERIFIED_REFERENCE_LIST):
        if not path.exists():
            continue
        original = path.read_text(encoding="utf-8")
        kept = [line for line in original.splitlines() if line.partition(" - ")[0] not in cves]
        updated = "\n".join(kept) + ("\n" if kept and original.endswith("\n") else "")
        if updated != original:
            path.write_text(updated, encoding="utf-8")


def inventory_line_key(path: Path, line: str) -> str:
    cve_id, separator, url = line.partition(" - ")
    return f"{cve_id} - {poc_link_key(url)}" if path == GITHUB_LIST and separator else line


def append_inventory(path: Path, mappings: dict[str, list[str]], *, dry_run: bool) -> int:
    import link_health
    existing = {inventory_line_key(path, line) for line in path.read_text(encoding="utf-8").splitlines()} \
        if path.exists() else set()
    additions = []
    for cve_id, urls in sorted(mappings.items()):
        for url in urls:
            line = f"{cve_id} - {url}"
            key = inventory_line_key(path, line)
            if url and key not in existing and not link_health.unavailable(url):
                additions.append(line)
                existing.add(key)
    additions.sort()
    if not additions or dry_run:
        return len(additions)
    prefix = ""
    if path.exists() and path.stat().st_size and not path.read_bytes().endswith(b"\n"):
        prefix = "\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(prefix + "\n".join(additions) + "\n")
    return len(additions)


def reconcile_inventory(
    path: Path,
    section: str,
    mappings: dict[str, list[str]],
    *,
    dry_run: bool,
) -> tuple[int, int]:
    """Make an inventory an exact view of its markdown section."""
    import link_health
    expected: set[str] = set()
    for md_path in CVES.glob("[12][0-9][0-9][0-9]/CVE-*.md"):
        body = md_path.read_text(encoding="utf-8", errors="replace")
        if markdown_record_status(body) in {"REJECTED", "ABSENT"}:
            continue
        expected.update(f"{md_path.stem} - {url}" for url in section_links(body, section))
    expected.update(
        f"{cve_id} - {url}"
        for cve_id, urls in mappings.items()
        for url in urls
        if url
    )
    expected = {line for line in expected if not link_health.unavailable(line.split(" - ", 1)[1])}
    expected_by_key = {inventory_line_key(path, line): line for line in sorted(expected)}
    current_lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    seen: set[str] = set()
    kept: list[str] = []
    for line in current_lines:
        key = inventory_line_key(path, line)
        if key in expected_by_key and key not in seen:
            kept.append(line)
            seen.add(key)
    additions = len(expected_by_key) - len(seen)
    removals = len(current_lines) - len(kept)
    if not dry_run and (additions or removals):
        path.write_text(
            "\n".join([*kept, *(line for key, line in sorted(expected_by_key.items()) if key not in seen)]) + "\n",
            encoding="utf-8",
        )
    return additions, removals


def write_state(fetch_time: str, *, dry_run: bool) -> None:
    if not fetch_time or dry_run:
        return
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(
        json.dumps({"cvelist_fetch_time": fetch_time}, indent=2) + "\n",
        encoding="utf-8",
    )


def load_discovery_state() -> dict[str, Any]:
    if not DISCOVERY_STATE_FILE.exists():
        return {"years": {}, "pending": {}}
    state = json.loads(DISCOVERY_STATE_FILE.read_text(encoding="utf-8"))
    if not isinstance(state, dict) or not all(isinstance(state.get(key), dict) for key in ("years", "pending")):
        raise ValueError("Invalid GitHub discovery state")
    for year, endpoint in state["years"].items():
        if not re.fullmatch(r"\d{4}", year):
            raise ValueError("Invalid GitHub discovery year")
        date.fromisoformat(endpoint)
    for key in ("created", "created_retry_from", "pushed", "pushed_retry_from",
                "description", "description_retry_from", "readme", "readme_retry_from", "readme_current"):
        if key in state:
            created = datetime.fromisoformat(state[key])
            if created.tzinfo is None or created.utcoffset() is None:
                raise ValueError("Invalid GitHub created discovery checkpoint")
    if type(state.get("readme_retry_migrated", False)) is not bool:
        raise ValueError("Invalid GitHub README retry migration state")
    if not isinstance(state.get("pushed_processed", []), list) or any(
        not isinstance(key, str) or "|" not in key for key in state.get("pushed_processed", [])
    ):
        raise ValueError("Invalid GitHub pushed discovery progress")
    if not isinstance(state.get("description_processed", []), list) or any(
        not isinstance(key, str) or "|" not in key for key in state.get("description_processed", [])
    ):
        raise ValueError("Invalid GitHub description discovery progress")
    if not isinstance(state.get("readme_processed", []), list) or any(
        not isinstance(key, str) or "|" not in key for key in state.get("readme_processed", [])
    ):
        raise ValueError("Invalid GitHub README discovery progress")
    tree_progress = state.get("readme_tree_progress", {})
    if not isinstance(tree_progress, dict):
        raise ValueError("Invalid GitHub README tree progress")
    for name, row in tree_progress.items():
        if (not isinstance(name, str) or not re.fullmatch(r"[^/]+/[^/]+", name)
                or not isinstance(row, dict) or not source_artifacts.valid_revision(str(row.get("revision") or ""))
                or not isinstance(row.get("trees"), dict) or any(
                    not isinstance(oid, str) or not source_artifacts.valid_revision(oid) or not isinstance(found, bool)
                    for oid, found in row["trees"].items())):
            raise ValueError("Invalid GitHub README tree progress")
        active = row.get("active")
        if active is not None and (not isinstance(active, dict)
                or not source_artifacts.valid_revision(str(active.get("root") or ""))
                or any(not isinstance(active.get(key), list) or any(
                    not isinstance(oid, str) or not source_artifacts.valid_revision(oid)
                    for oid in active[key]) for key in ("pending", "visited"))):
            raise ValueError("Invalid GitHub README tree progress")
    description_pending = state.get("description_pending", [])
    if not isinstance(description_pending, list):
        raise ValueError("Invalid GitHub description review queue")
    pending_pairs = set()
    for row in description_pending:
        if (not isinstance(row, dict) or not is_valid_cve(str(row.get("cve") or ""))
                or not re.fullmatch(r"[^/]+/[^/]+", str(row.get("repository") or ""))
                or not source_artifacts.valid_revision(str(row.get("revision") or ""))):
            raise ValueError("Invalid GitHub description review candidate")
        pair = (row["cve"], row["repository"].lower())
        if pair in pending_pairs:
            raise ValueError("Duplicate GitHub description review candidate")
        if row.get("last_replayed_at") is not None:
            replayed = datetime.fromisoformat(str(row["last_replayed_at"]))
            if replayed.tzinfo is None or replayed.utcoffset() is None:
                raise ValueError("Invalid GitHub description replay time")
        pending_pairs.add(pair)
    for cve_id, entry in state["pending"].items():
        if not is_valid_cve(cve_id) or not isinstance(entry, dict) or any(
            not isinstance(entry.get(key), list) or any(not isinstance(url, str) for url in entry[key])
            for key in ("github", "references")
        ):
            raise ValueError("Invalid pending GitHub discovery")
    return state


def readme_coverage_is_contiguous(state: dict[str, Any]) -> bool:
    """Whether the durable backlog reaches the repeated current README window."""
    if state.get("readme_tree_progress") or state.get("readme_retry_from"):
        return False
    try:
        backlog = datetime.fromisoformat(str(state["readme"]))
        current = datetime.fromisoformat(str(state["readme_current"]))
    except (KeyError, ValueError):
        return False
    if backlog.tzinfo is None or current.tzinfo is None:
        return False
    return backlog >= current - timedelta(hours=1) - README_OVERLAP


def readme_outstanding_from(state: dict[str, Any]) -> datetime | None:
    checkpoints = [datetime.fromisoformat(state[key]).astimezone(timezone.utc)
                   for key in ("readme", "readme_retry_from") if state.get(key)]
    return min(checkpoints) if checkpoints else None


def advance_readme_checkpoints(state: dict[str, Any], completed_backlog: list[datetime],
                               completed_current: list[datetime], now: datetime) -> None:
    prior = (datetime.fromisoformat(state["readme"]).astimezone(timezone.utc)
             if state.get("readme") else None)
    retrying = bool(state.get("readme_retry_from"))
    if completed_backlog:
        end = completed_backlog[-1]
        if prior is None or not retrying or end >= prior:
            state["readme"] = max(end, prior or end).isoformat()
            state.pop("readme_retry_from", None)
        else:
            state["readme_retry_from"] = end.isoformat()
    elif "readme" not in state:
        state.setdefault("readme_retry_from", (now - timedelta(days=1)).isoformat())
    if completed_current:
        end = completed_current[-1]
        state["readme_current"] = end.isoformat()
        frontier = readme_outstanding_from(state)
        if frontier is not None and frontier >= end - timedelta(hours=1) - README_OVERLAP:
            state["readme"] = max(end, prior or end).isoformat()
            state.pop("readme_retry_from", None)
    else:
        current_start = now - timedelta(hours=1) - README_OVERLAP
        readme_frontier = (datetime.fromisoformat(state["readme"]).astimezone(timezone.utc)
                           if state.get("readme") else None)
        if readme_frontier is not None and current_start < readme_frontier:
            retry_from = readme_outstanding_from(state)
            if retry_from is None or current_start < retry_from:
                state["readme_retry_from"] = current_start.isoformat()


def select_rotating_year(current_year: int, recent_years: int, checkpoints: dict[str, str]) -> int:
    older_years = range(1999, current_year - recent_years + 1)
    if not older_years:
        raise ValueError("No older CVE year remains outside the recent scan")
    return min(older_years, key=lambda year: (
        date.fromisoformat(checkpoints[str(year)]) if str(year) in checkpoints else date.min,
        -year,
    ))


def write_discovery_state(state: dict[str, Any]) -> None:
    DISCOVERY_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = DISCOVERY_STATE_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(DISCOVERY_STATE_FILE)


def newest_delta_time() -> str:
    log = http_json(CVELIST_DELTA_LOG_URL)
    if not isinstance(log, list) or not log:
        raise RuntimeError("CVE List V5 delta log is empty")
    return str(log[0].get("fetchTime") or "")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Discover and ingest CVE PoC links")
    parser.add_argument("--bootstrap-delta", action="store_true", help="Explicitly initialize a missing checkpoint from all retained CVE delta batches; earlier history needs a separate backfill")
    parser.add_argument("--catch-up-dir", type=Path, help="CVE List V5 Git checkout root; verifies every tracked CVE JSON against pinned HEAD before recovery")
    parser.add_argument("--backfill-dir", type=Path, help="Local CVE List V5 year directory")
    parser.add_argument("--year", type=int, help="Year to backfill")
    parser.add_argument("--lookback-days", type=int, default=3, help="GitHub pushed-date overlap")
    parser.add_argument("--years", type=int, default=2, help="Number of recent years to scan")
    parser.add_argument("--all-years", action="store_true", help="Scan every CVE year since 1999")
    parser.add_argument("--rotate-older-year", action="store_true", help="Also scan the least recently completed older CVE year through today")
    parser.add_argument("--cve", action="append", default=[], help="Process one CVE ID")
    parser.add_argument("--skip-github", action="store_true", help="Skip GitHub repository discovery")
    parser.add_argument("--skip-readmes", action="store_true", help="Skip the old-year README discovery lane")
    parser.add_argument("--readme-only", action="store_true", help="Run only the bounded old-year README discovery lane")
    parser.add_argument("--readme-budget-seconds", type=int, default=360,
                        help="Time budget for --readme-only, leaving room to publish checkpoints")
    parser.add_argument("--skip-cvelist", action="store_true", help="Skip CVE List V5 references")
    parser.add_argument("--pending-only", action="store_true", help="Publish saved candidates and enrich pending metadata without GitHub discovery")
    parser.add_argument("--dry-run", action="store_true", help="Report changes without writing files")
    parser.add_argument("--cvelist-dir", type=Path, help="Local CVE List V5 checkout")
    parser.add_argument(
        "--refresh-headers",
        action="store_true",
        help="Rewrite the heading, badges and description of every record that --cvelist-dir has, and do nothing else",
    )
    args = parser.parse_args()
    if args.pending_only:
        if args.backfill_dir or args.catch_up_dir or args.refresh_headers or args.bootstrap_delta:
            parser.error("--pending-only cannot be combined with backfill, catch-up or header refresh")
        args.skip_github = args.skip_cvelist = True
    if args.readme_only:
        if (args.skip_github or args.skip_readmes or args.pending_only or args.cve or args.all_years
                or args.rotate_older_year or args.backfill_dir or args.catch_up_dir
                or args.bootstrap_delta or args.refresh_headers):
            parser.error("--readme-only requires unfiltered GitHub discovery")
        args.skip_cvelist = True
    if args.readme_budget_seconds < 1:
        parser.error("--readme-budget-seconds must be positive")
    if args.bootstrap_delta and (args.catch_up_dir or args.backfill_dir or args.cve or args.skip_cvelist or args.refresh_headers):
        parser.error("--bootstrap-delta cannot be filtered, skipped, or combined with catch-up/backfill/header refresh")
    if bool(args.backfill_dir) != bool(args.year):
        parser.error("--backfill-dir and --year must be used together")
    if args.catch_up_dir and (args.backfill_dir or args.cve or args.skip_cvelist or args.refresh_headers):
        parser.error("--catch-up-dir cannot be filtered, skipped, or combined with backfill/header refresh")
    if args.lookback_days < 1 or args.years < 1:
        parser.error("--lookback-days and --years must be positive")
    if args.rotate_older_year:
        if (args.all_years or args.cve or args.backfill_dir or args.skip_github
                or args.pending_only or args.catch_up_dir or args.bootstrap_delta or args.refresh_headers):
            parser.error("--rotate-older-year requires unfiltered GitHub discovery")
        if args.years >= datetime.now(timezone.utc).year - 1998:
            parser.error("--rotate-older-year needs an older year outside --years")
    return args


def main() -> int:
    args = parse_args()
    cve_filter = {cve.upper() for cve in args.cve if is_valid_cve(cve.upper())}
    if args.cve and len(cve_filter) != len(args.cve):
        raise SystemExit("Every --cve value must be a valid CVE ID")

    if args.refresh_headers:
        if not args.cvelist_dir or not args.cvelist_dir.is_dir():
            raise SystemExit("--refresh-headers needs --cvelist-dir pointing at a CVE List V5 checkout")
        seen, refreshed = refresh_all_record_headers(args.cvelist_dir, dry_run=args.dry_run)
        print(f"Record headers: {seen:,} records read, {refreshed:,} refreshed")
        return 0

    backfill = bool(args.backfill_dir)
    records: dict[str, dict[str, Any]] = {}
    references: dict[str, list[str]] = {}
    record_paths: dict[str, Path] = {}
    checkpoint = ""
    discovery_now = datetime.now(timezone.utc).replace(microsecond=0)
    discovery_end = discovery_now.date()
    pending_only = getattr(args, "pending_only", False)
    discovery_state = load_discovery_state() if pending_only or (not args.skip_github and not cve_filter) else None
    failures: list[str] = []
    completed_years: set[int] = set()
    completed_created: list[datetime] = []
    completed_pushed: list[datetime] = []
    pushed_processed = set(discovery_state.get("pushed_processed", [])) if discovery_state else set()
    completed_description: list[datetime] = []
    completed_readme: list[datetime] = []
    completed_readme_current: list[datetime] = []
    readme_processed = set(discovery_state.get("readme_processed", [])) if discovery_state else set()
    readme_tree_progress = discovery_state.get("readme_tree_progress", {}) if discovery_state else {}
    readme_only = getattr(args, "readme_only", False)
    include_readmes = (readme_only or not getattr(args, "skip_readmes", False)) and not (
        backfill or cve_filter or args.all_years)
    if (include_readmes and not args.skip_github and discovery_state is not None
            and not discovery_state.get("readme_retry_migrated", False)):
        # Older runs could advance the backlog past a failed current window.
        # Revisit the unconfirmed range once before using the new retry state.
        readme_frontier = readme_outstanding_from(discovery_state)
        if readme_frontier is not None and not discovery_state.get("readme_retry_from"):
            last_current = discovery_state.get("readme_current")
            if last_current:
                last_current_at = datetime.fromisoformat(last_current).astimezone(timezone.utc)
                missed_start = (last_current_at - timedelta(hours=1) - README_OVERLAP
                                if (readme_frontier > last_current_at
                                    or discovery_now - last_current_at > timedelta(hours=1)) else None)
            else:
                missed_start = readme_frontier - timedelta(days=1)
            if missed_start is not None and missed_start < readme_frontier:
                discovery_state["readme_retry_from"] = missed_start.isoformat()
        discovery_state["readme_retry_migrated"] = True
    description_processed = set(discovery_state.get("description_processed", [])) if discovery_state else set()
    reviewed_description_revisions = {
        (review["cve"], review["repository"].lower(), review["revision"])
        for review in source_artifacts.load_reviews()
    } if discovery_state else set()
    description_pending = {
        (row["cve"], row["repository"].lower()): row
        for row in (discovery_state.get("description_pending", []) if discovery_state else [])
        if (row["cve"], row["repository"].lower(), row["revision"]) not in reviewed_description_revisions
        and row["cve"] not in source_artifacts.excluded_cves(row["repository"], row["revision"])
    }
    searched_ends: dict[int, date] = {}
    years: list[int] = []

    if not args.skip_cvelist:
        if getattr(args, "catch_up_dir", None):
            records, references, checkpoint = load_catch_up_records(args.catch_up_dir)
            references = filter_live_references(references)
        elif backfill:
            records, references, record_paths = load_backfill_records(
                args.backfill_dir,
                args.year,
                cve_filter,
            )
            print(f"CVE List V5 backfill: {len(references)} CVEs with PoC references")
        else:
            try:
                records, references, checkpoint = load_incremental_records(cve_filter, bootstrap=getattr(args, "bootstrap_delta", False))
                references = filter_live_references(references)
            except (RuntimeError, error.URLError, TimeoutError, http.client.HTTPException) as exc:
                if getattr(args, "bootstrap_delta", False):
                    raise
                checkpoint = ""
                failures.append(f"CVE List refresh: {exc}")

    github: dict[str, list[str]] = {}
    if not args.skip_github:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
        current_year = datetime.now(timezone.utc).year
        rotating_year = None
        if backfill:
            years = [args.year]
        elif readme_only:
            years = []
        elif args.all_years:
            years = list(range(current_year, 1998, -1))
        else:
            years = list(range(current_year, current_year - args.years, -1))
            if getattr(args, "rotate_older_year", False):
                rotating_year = select_rotating_year(current_year, args.years, discovery_state["years"])
                years.append(rotating_year)
        github = discover_github_pocs(
            token,
            years=years,
            lookback_days=args.lookback_days,
            backfill=backfill,
            cve_filter=cve_filter,
            window_end=discovery_end,
            checkpoints=discovery_state["years"] if discovery_state else None,
            artifact_cache_write=not args.dry_run,
            failures=failures,
            completed_years=completed_years,
            searched_ends=searched_ends,
            rotating_year=rotating_year,
            include_created=not readme_only,
            created_window_end=discovery_now,
            created_checkpoint=(discovery_state.get("created") or discovery_state.get("created_retry_from"))
                               if discovery_state else None,
            completed_created=completed_created,
            include_pushed_names=not readme_only and not backfill and not cve_filter and not args.all_years,
            pushed_window_end=discovery_now,
            pushed_checkpoint=(discovery_state.get("pushed") or discovery_state.get("pushed_retry_from"))
                              if discovery_state else None,
            pushed_processed=pushed_processed,
            completed_pushed=completed_pushed,
            include_readmes=include_readmes,
            readme_window_end=discovery_now,
            readme_checkpoint=((readme_outstanding_from(discovery_state)
                                or discovery_now - timedelta(days=1)).isoformat()
                               if discovery_state else None),
            readme_processed=readme_processed,
            readme_tree_progress=readme_tree_progress,
            readme_budget_seconds=getattr(args, "readme_budget_seconds", 360) if readme_only else None,
            completed_readme=completed_readme,
            completed_readme_current=completed_readme_current,
            description_pending=description_pending,
        )
        print(f"GitHub discovery: {sum(len(urls) for urls in github.values())} links for {len(github)} CVEs")
        if not readme_only and not backfill and not cve_filter and not args.all_years:
            description_failures: list[str] = []
            description_links = discover_github_descriptions(
                token, lookback_days=args.lookback_days, window_end=discovery_end,
                artifact_cache_write=not args.dry_run, failures=description_failures,
                description_window_end=discovery_now,
                description_checkpoint=(discovery_state.get("description")
                                        or discovery_state.get("description_retry_from")),
                description_processed=description_processed, description_pending=description_pending,
                completed_description=completed_description,
            )
            for cve_id, links in description_links.items():
                github[cve_id] = stable_unique([*github.get(cve_id, []), *links])
            failures.extend(description_failures)

    if backfill:
        for cve_id in set(github) - set(records):
            path = record_paths.get(cve_id)
            if path and (record := read_record(path)):
                records[cve_id] = record
    if discovery_state is not None:
        for cve_id, pending in discovery_state["pending"].items():
            if readme_only and cve_id not in github and cve_id not in references:
                continue
            if cve_filter and cve_id not in cve_filter:
                continue
            if backfill and int(cve_id.split("-")[1]) not in years:
                continue
            for mappings, field in ((github, "github"), (references, "references")):
                if pending[field]:
                    mappings[cve_id] = stable_unique([*mappings.get(cve_id, []), *pending[field]])
    candidates = set(github) | set(references)
    # Source-specific importers also create provisional entries. Enrich them
    # even when their repositories are no longer in the GitHub search window.
    pending_metadata = set() if readme_only else {
        cve_id for cve_id, entry in load_record_state().items()
        if entry.get("status") != "REJECTED"
        and (not cve_filter or cve_id in cve_filter)
        and (CVES / cve_id.split("-")[1] / f"{cve_id}.md").exists()
    }
    known_records = set(records)
    created, _ = ensure_cve_entries(
        candidates | pending_metadata, dry_run=args.dry_run, records=records, failures=failures,
    )
    # An hourly metadata retry can be the first time a CNA's public PoC
    # references become available. Publish them without waiting for the delta job.
    blacklist = load_blacklist()
    enriched_references = {cve_id: poc_references(records[cve_id], blacklist)
                           for cve_id in set(records) - known_records}
    for cve_id, selected in filter_live_references(enriched_references).items():
        references[cve_id] = stable_unique([*references.get(cve_id, []), *selected])
    candidates.update(references)

    stats, accepted_github, accepted_references = sync_markdown(
        records,
        github,
        references,
        dry_run=args.dry_run,
    )
    stats.created = sorted(set(stats.created) | created)
    if readme_only:
        github_additions = append_inventory(GITHUB_LIST, accepted_github, dry_run=args.dry_run)
        reference_additions = append_inventory(REFERENCE_LIST, accepted_references, dry_run=args.dry_run)
        github_removals = reference_removals = 0
    else:
        github_additions, github_removals = reconcile_inventory(
            GITHUB_LIST,
            "#### Github",
            accepted_github,
            dry_run=args.dry_run,
        )
        reference_additions, reference_removals = reconcile_inventory(
            REFERENCE_LIST,
            "#### Reference",
            accepted_references,
            dry_run=args.dry_run,
        )
    verified_reference_additions = append_inventory(
        VERIFIED_REFERENCE_LIST,
        accepted_references,
        dry_run=args.dry_run,
    )

    # A record that changed upstream may have a new title, vendor or product
    # list; the ones fetched this run are refreshed in place.
    refreshed = refresh_record_headers(records, dry_run=args.dry_run)
    dated = record_dates(records, dry_run=args.dry_run)
    if not backfill and not cve_filter:
        write_state(checkpoint, dry_run=args.dry_run)
    if discovery_state is not None and not args.dry_run:
        for cve_id in candidates:
            record = records.get(cve_id) or {}
            path = CVES / cve_id.split("-")[1] / f"{cve_id}.md"
            status = (markdown_record_status(path.read_text(encoding="utf-8")) if path.exists() else
                      str((record.get("cveMetadata") or {}).get("state")
                          or load_record_state().get(cve_id, {}).get("status") or "UNAVAILABLE").upper())
            if status in {"PUBLISHED", "REJECTED"}:
                discovery_state["pending"].pop(cve_id, None)
            else:
                prior = discovery_state["pending"].get(cve_id, {})
                discovery_state["pending"][cve_id] = {
                    "github": stable_unique([*prior.get("github", []), *github.get(cve_id, [])]),
                    "references": stable_unique([*prior.get("references", []), *references.get(cve_id, [])]),
                    "status": status,
                    "checked": discovery_now.isoformat(),
                }
        discovery_state["years"].update({str(year): searched_ends[year].isoformat() for year in completed_years})
        if completed_created:
            discovery_state["created"] = completed_created[-1].isoformat()
            discovery_state.pop("created_retry_from", None)
        elif not readme_only and not backfill and not cve_filter and not args.skip_github \
                and "created" not in discovery_state:
            discovery_state.setdefault("created_retry_from", (discovery_now - timedelta(days=1)).isoformat())
        if completed_pushed:
            discovery_state["pushed"] = completed_pushed[-1].isoformat()
            discovery_state.pop("pushed_retry_from", None)
        elif not readme_only and not backfill and not cve_filter and not args.all_years and not args.skip_github \
                and "pushed" not in discovery_state:
            discovery_state.setdefault("pushed_retry_from", (discovery_now - timedelta(days=1)).isoformat())
        if not readme_only and not backfill and not cve_filter and not args.all_years and not args.skip_github:
            if pushed_processed:
                boundary = discovery_state.get("pushed") or discovery_state.get("pushed_retry_from")
                if boundary:
                    floor = datetime.fromisoformat(boundary) - timedelta(days=1)
                    pushed_processed.intersection_update(
                        filter_recent_repository_progress(pushed_processed, floor))
                discovery_state["pushed_processed"] = sorted(pushed_processed)
            else:
                discovery_state.pop("pushed_processed", None)
            if completed_description:
                discovery_state["description"] = completed_description[-1].isoformat()
                discovery_state.pop("description_retry_from", None)
            elif "description" not in discovery_state:
                discovery_state.setdefault("description_retry_from", (discovery_now - timedelta(days=1)).isoformat())
            if description_processed:
                boundary = (discovery_state.get("description")
                            or discovery_state.get("description_retry_from"))
                if boundary:
                    floor = datetime.fromisoformat(boundary) - timedelta(days=1)
                    description_processed.intersection_update(
                        filter_recent_repository_progress(description_processed, floor))
                discovery_state["description_processed"] = sorted(description_processed)
            else:
                discovery_state.pop("description_processed", None)
            discovery_state["description_pending"] = list(description_pending.values())
        if include_readmes and not args.skip_github:
            advance_readme_checkpoints(discovery_state, completed_readme, completed_readme_current, discovery_now)
            if readme_processed:
                floor = readme_outstanding_from(discovery_state) - README_OVERLAP - timedelta(hours=1)

                def progress_is_recent(key: str) -> bool:
                    stamp = key.rsplit("|", 1)[-1]
                    if not stamp:
                        return False
                    try:
                        pushed_at = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                    except ValueError:
                        return False
                    return pushed_at.tzinfo is not None and pushed_at.astimezone(timezone.utc) >= floor

                readme_processed = {key for key in readme_processed if progress_is_recent(key)}
                discovery_state["readme_processed"] = sorted(readme_processed)
            else:
                discovery_state.pop("readme_processed", None)
            if readme_tree_progress:
                discovery_state["readme_tree_progress"] = readme_tree_progress
            else:
                discovery_state.pop("readme_tree_progress", None)
            discovery_state["description_pending"] = list(description_pending.values())
        write_discovery_state(discovery_state)

    reported_discovery_state = discovery_state.copy() if discovery_state is not None else None
    if args.dry_run and include_readmes and not args.skip_github and reported_discovery_state is not None:
        advance_readme_checkpoints(reported_discovery_state, completed_readme, completed_readme_current,
                                   discovery_now)
    if readme_only and reported_discovery_state is not None:
        def lag(key: str) -> str:
            value = (readme_outstanding_from(reported_discovery_state) if key == "readme" else
                     datetime.fromisoformat(reported_discovery_state[key])
                     if reported_discovery_state.get(key) else None)
            if value is None:
                return "unknown"
            hours = max(0, (discovery_now - value).total_seconds() / 3600)
            return f"{hours:.1f}h"

        review_count = len(description_pending)
        summary = (f"README discovery: current lag {lag('readme_current')}, "
                   f"backlog lag {lag('readme')}, "
                   f"{len(readme_processed)} saved repository revisions, "
                   f"shared review queue {review_count} pairs, "
                   f"time-bounded current + {README_BACKLOG_CANDIDATE_LIMIT} backlog repositories")
        print(summary)
        if summary_path := os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write(f"### Old-year README discovery\n\n{summary}\n\n")

    if not readme_only and not backfill and not cve_filter and not args.skip_github \
            and (not completed_created or completed_created[-1] < discovery_now):
        failures.append("GitHub CVE-named creation discovery has not reached the current window")
    if not readme_only and not backfill and not cve_filter and not args.all_years and not args.skip_github \
            and (not completed_pushed or completed_pushed[-1] < discovery_now):
        failures.append("GitHub old-year pushed-name discovery has not reached the current window")
    if not readme_only and not backfill and not cve_filter and not args.all_years and not args.skip_github \
            and (not completed_description or completed_description[-1] < discovery_now):
        failures.append("GitHub old-year description discovery has not reached the current window")
    if include_readmes and not args.skip_github \
            and (not completed_readme_current or completed_readme_current[-1] < discovery_now):
        failures.append("GitHub old-year README current window has not completed")
    if include_readmes and not args.skip_github:
        backlog_from = readme_outstanding_from(reported_discovery_state) or discovery_now - timedelta(days=1)
        if backlog_from < discovery_now:
            print(f"::notice::GitHub old-year README backlog remains from {backlog_from.isoformat()}")

    print(
        f"Created: {len(stats.created)} | Updated: {len(stats.updated)} | "
        f"Skipped: {len(stats.skipped)}"
    )
    print(
        f"Inventory changes: +{github_additions}/-{github_removals} GitHub | "
        f"+{reference_additions}/-{reference_removals} references | "
        f"{verified_reference_additions} verified references added | "
        f"{dated} publication dates | {refreshed} headers refreshed"
    )
    if stats.skipped:
        for entry in stats.skipped[:20]:
            print(f"Skipped {entry}")
        if len(stats.skipped) > 20:
            print(f"Skipped {len(stats.skipped) - 20} additional CVEs")
    for failure in failures:
        print(f"::warning::{failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
