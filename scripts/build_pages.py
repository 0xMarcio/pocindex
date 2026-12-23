#!/usr/bin/env python3
"""Render the homepage, CVE and browse pages, 404 page and content-date manifests.

GitHub Pages serves the generated .html files at extensionless URLs.
"""

from __future__ import annotations

import html
import hashlib
import json
import re
import os
import sys
from collections import Counter, defaultdict
from datetime import date, datetime, timezone
from decimal import ROUND_HALF_UP, Decimal
from functools import lru_cache
from string import Template
from urllib import error, request
from urllib.parse import unquote, urlsplit

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from brand import BRAND, CREDITS, DESCRIPTION, FONT, REPO, SITE, SPONSOR, TITLE, host
from update_cves import PENDING_DESCRIPTION

DOCS = os.path.join(ROOT, "docs")
RELATED = 6
SEVERITIES = {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
ADVISORY_TAGS = {"Third Party Advisory", "GitHub Advisory", "Mitigation", "Advisory"}
LASTMOD = "page_lastmod.json"
PAGE_STATE = "page_state.json"
# What this build changed on the site, one page a line, for index_now.py.
CHANGED = os.path.join(ROOT, "changed_pages.txt")
CHANGED_LIMIT = 10_000
TREND_ROWS = 20
# Rows of one source a CVE page shows before the rest folds away.
OPEN_ROWS = 25

SOURCES = (
    ("msf", "Metasploit"),
    ("nuclei", "Nuclei"),
    ("edb", "Exploit-DB"),
    ("vulhub", "Vulhub"),
    ("collections", "Collections"),
)

# A curated path goes by its file name in these repositories, and by what
# follows these folders in others.
NAMED_BY_LEAF = {"zan8in/afrog", "chaitin/xray", "helloexp/0day", "tzwlhack/vulnerability"}
COLLECTION_ROOTS = {"google/security-research": "pocs/", "github/securitylab": "SecurityExploits/",
                    "rapid7/metasploit-framework": "modules/"}

# A page snapshot is https on web.archive.org, a 14-digit UTC capture time and
# the http(s) page captured; a save request is not one.
WAYBACK = "https://web.archive.org/web/"
CAPTURE = re.compile(r'https://web\.archive\.org/web/([0-9]{14})/(https?://[^\x00-\x20\x7f"<>\\]+)')
AUTHORITY = re.compile(r"https?://([^/?#@\x00-\x20\x7f\\]*)(?=[/?#]|\Z)")
# A saved source file: the raw bytes of one file at a pinned commit of the
# page's own GitHub repository, or the JSON of the page's own HackerOne report.
RAW_FILE = re.compile(r"https://raw\.githubusercontent\.com/([^/?#]+)/([^/?#]+)/([0-9a-f]{40}(?:[0-9a-f]{24})?)/([^?#]+)")
REPORT_PAGE = re.compile(r"https?://[^/?#]*/reports/([0-9]+)/?(?:[?#]|\Z)")
REPORT_JSON = re.compile(r"https://(?:www\.)?hackerone\.com/reports/([0-9]+)\.json")
DOT_SEGMENT = re.compile(r"(?:\.|%2e){1,2}", re.I)
# What a CVE record puts before its description, as ** DISPUTED **.
MARKERS = re.compile(r"(?:\*\*[^*]+\*\*\s*)+")
# What records put where the name of a vendor or a product belongs.
NO_NAME = {"unspecified", "[unknown]", "na", "multiple", "security-advisories"}


@lru_cache(maxsize=None)
def asset_url(name: str) -> str:
    with open(os.path.join(DOCS, name), "rb") as handle:
        version = hashlib.sha256(handle.read()).hexdigest()[:16]
    return f"/{name}?v={version}"


def load(name: str) -> dict | list:
    with open(os.path.join(DOCS, name), encoding="utf-8") as handle:
        return json.load(handle)


def load_optional(name: str) -> dict:
    """An enrichment the pages render without. A missing file is empty; one that
    is present but not an object stops the build like any other bad input."""
    if not os.path.exists(os.path.join(DOCS, name)):
        return {}
    payload = load(name)
    if not isinstance(payload, dict):
        raise ValueError(f"Invalid {name}: expected a JSON object")
    return payload


def esc(value) -> str:
    return html.escape(str("" if value is None else value), quote=True)


def json_ld(payload: dict) -> str:
    """Escape JSON for an HTML script element without changing its parsed value."""
    text = json.dumps(payload, separators=(",", ":"))
    for char in ("<", ">", "&"):
        text = text.replace(char, f"\\u{ord(char):04x}")
    return text


# Words that open a sentence and end no name, as Any does in google.protobuf.Any.
OPENINGS = ("This|The|These|There|It|An|In|On|At|For|By|As|If|When|Since|After|Due|With|Using|However|Specifically|"
            "Note|Please|All|One|You|Your|We|Users|Attackers|Exploitation|Successful|Affected")
STUCK = re.compile(rf"(?<!\S)([\"'(\[]*[A-Za-z'\u2019-]*[a-z)\]]{{2}}[\"'\u2019]?[.!?])(?=(?:{OPENINGS})[ ,])")


def prose(text: str | None) -> str:
    """A text on one line, with the space that some CVE records lost between two
    sentences: "to trigger this vulnerability.This issue affects"."""
    return STUCK.sub(r"\1 ", " ".join((text or "").split()))


def short(text: str, limit: int) -> str:
    text = prose(text)
    if len(text) <= limit:
        return text
    return text[: limit - 1].rsplit(" ", 1)[0].rstrip(".,;: ") + "…"


def canonical_cvss(rows: list) -> list | None:
    """Use the first scored assessment, matching the search results."""
    for row in rows or []:
        if isinstance(row[1], (int, float)):
            return row
    return None


def rating(rows: list, template: dict | None) -> tuple[float | None, str]:
    """A CVE's score and severity: its first scored assessment, or else what a
    Nuclei template says."""
    if cvss := canonical_cvss(rows):
        return cvss[1], str(cvss[2] or "").upper()
    score, word = (template or {}).get("cvss"), str((template or {}).get("severity") or "").upper()
    if word not in SEVERITIES:
        return None, ""
    return score if isinstance(score, (int, float)) else None, word


def unique_cvss(rows: list) -> list:
    """Keep one row per distinct version, score and vector."""
    seen: set = set()
    kept = []
    for row in rows or []:
        if not isinstance(row[1], (int, float)):
            continue
        key = (str(row[0]), row[1], str(row[3]))
        if key in seen:
            continue
        seen.add(key)
        kept.append(row)
    return kept


# By address, or by the domain an address leaves.
ASSESSORS = {
    "nvd@nist.gov": "NVD",
    "cve@mitre.org": "MITRE",
    "github advisory database": "GitHub",
    "psirt@us.ibm.com": "IBM",
    "ics-cert@hq.dhs.gov": "ICS-CERT",
    "cybersecurity@ch.abb.com": "ABB",
    "cert": "CERT", "cyberdanube": "CyberDanube", "fluidattacks": "Fluid Attacks", "github": "GitHub",
    "gitlab": "GitLab", "hackerone": "HackerOne", "incibe": "INCIBE", "jfrog": "JFrog", "jpcert": "JPCERT",
    "mongodb": "MongoDB", "ncsc": "NCSC", "nvidia": "NVIDIA", "paloaltonetworks": "Palo Alto Networks",
    "redhat": "Red Hat", "suse": "SUSE", "trendmicro": "Trend Micro", "usom": "USOM", "vmware": "VMware",
    "vuldb": "VulDB", "vulncheck": "VulnCheck", "wpscan": "WPScan", "zephyrproject": "Zephyr",
}


def assessor(row: list) -> str:
    """Who scored it, from row[4].

    row[5] is the assessment type, Primary or Secondary, and labelling with it
    left 129 pages showing two rows both marked "Secondary", the repetition
    the label was added to explain. row[4] names the party, which is the thing
    that actually differs. Scoring CNAs identify themselves by contact address
    or by UUID, so an address becomes its domain and a UUID stays generic.
    """
    raw = str(row[4]).strip() if len(row) > 4 and row[4] else ""
    if not raw:
        return str(row[5]) if len(row) > 5 and row[5] else ""
    known = ASSESSORS.get(raw.lower())
    if known:
        return known
    if "@" in raw:
        domain = raw.rsplit("@", 1)[1].lower()
        parts = [p for p in domain.split(".") if p not in ("com", "org", "net", "gov", "io")]
        name = parts[0] if parts else domain
        return ASSESSORS.get(name) or (name.upper() if len(name) < 4 else name.capitalize())
    if re.fullmatch(r"[0-9a-f-]{32,36}", raw.lower()):
        return "CNA"
    return raw


def vector_text(value: object) -> str:
    """A CVSS vector without the metrics it leaves undefined, which says the
    same. All but a plain version 2 one may break between metrics."""
    vector = esc(re.sub(r"/[A-Z]+:X(?=/|\Z)", "", str(value or "")))
    return vector.replace("/", "/<wbr>") if len(vector) > 26 else vector


def ordinal(value: int) -> str:
    """1st, 2nd, 3rd, 4th. A hard-coded "th" printed 51th on 21,100 pages."""
    if 11 <= value % 100 <= 13:
        return f"{value}th"
    return f"{value}{ {1: 'st', 2: 'nd', 3: 'rd'}.get(value % 10, 'th') }"


def owner_of(url: str) -> str | None:
    repo = repo_of(url)
    return repo.split("/")[0] if repo else None


def repo_of(url: str) -> str | None:
    """owner/repo, the key repo_meta is stored under."""
    from build_site import repo_from_url
    return repo_from_url(url) or None


def artifact_label(url: str, folder: bool = False) -> str:
    """A curated link's path inside its repository, which is its name alone in
    some collections unless folder asks for the rest.
    Empty for a repository root or a link that is not into a repository."""
    repo = repo_of(url)
    if not repo:
        return ""
    parts = [part for part in urlsplit(url).path.split("/") if part][2:]
    if parts[:1] in (["tree"], ["blob"]):
        parts = parts[2:]
    if repo in NAMED_BY_LEAF and not folder:
        parts = parts[-1:]
    path = decoded("/".join(parts))
    root = COLLECTION_ROOTS.get(repo, "")
    return path[len(root):] if root and path.startswith(root) and len(path) > len(root) else path


def wayback_capture(url: object) -> dict | None:
    """The capture a snapshot URL names. Its time has to be a real one from 1996 on, when the Wayback Machine began."""
    match = CAPTURE.fullmatch(url) if isinstance(url, str) else None
    if not match:
        return None
    stamp, original = match.groups()
    try:
        moment = datetime(int(stamp[:4]), int(stamp[4:6]), int(stamp[6:8]),
                          int(stamp[8:10]), int(stamp[10:12]), int(stamp[12:]))
    except ValueError:
        return None
    return {"url": url, "stamp": stamp, "original": original} if moment.year >= 1996 else None


def link_host(url: str) -> str:
    """Lower-cased host of an http(s) link, without www. or a port. Empty for
    anything else, a link carrying credentials included."""
    match = AUTHORITY.match(url)
    return re.sub(r"^www\.", "", re.sub(r":[0-9]*\Z", "", match[1].lower())) if match else ""


def confirmed_snapshot(url: str, archives: dict, cve: str | None = None) -> dict | None:
    """The capture archives.json confirms for this exact link: a valid snapshot,
    stamped as recorded, of a page on the link's own host."""
    record = archives.get(url)
    if cve and isinstance(record, dict) and isinstance(record.get('cves'), list) and cve not in record['cves']:
        return None
    capture = wayback_capture(record.get("url")) if isinstance(record, dict) else None
    if not capture or capture["stamp"] != record.get("timestamp"):
        return None
    identity = snapshot_page_identity(url)
    return capture if identity and snapshot_page_identity(capture["original"]) == identity else None


def capture_date(stamp: str) -> str:
    return f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]} {stamp[8:10]}:{stamp[10:12]} UTC"


def archived_name(label: str, capture: dict | None) -> str:
    """The accessible name of a link that opens a snapshot in place of its original."""
    if not capture:
        return ""
    name = f"{label}, archived page snapshot captured {capture_date(capture['stamp'])}"
    return f' aria-label="{esc(name)}"'


def archive_link(url: str, label: str, archives: dict, cve: str | None = None) -> str:
    """The Wayback Machine beside a PoC link: the confirmed snapshot, or a
    lookup that claims nothing. A link that is itself a snapshot is stamped, and
    any other archive link gets nothing."""
    capture = wayback_capture(url)
    if capture:
        return ('<span class="wayback is-archived" title="Wayback Machine page snapshot captured '
                f'{capture_date(capture["stamp"])}, linked in place of the original" aria-hidden="true">archived</span>')
    host = link_host(url)
    if not host or re.search(r"(?:^|\.)archive\.org\Z", host):
        return ""
    snapshot = confirmed_snapshot(url, archives, cve)
    if snapshot:
        date = capture_date(snapshot["stamp"])
        name = f"snapshot of {label} on the Wayback Machine, captured {date}"
        return (f'<a class="wayback is-snapshot" href="{esc(snapshot["url"])}" target="_blank" rel="nofollow noopener" '
                f'title="Wayback Machine page snapshot, captured {date}" aria-label="{esc(name)}">snapshot</a>')
    name = f"find archive of {label} on the Wayback Machine"
    return (f'<a class="wayback is-lookup" href="{esc(WAYBACK + "*/" + url)}" target="_blank" rel="nofollow noopener" '
            f'title="Search the Wayback Machine for captures; none confirmed" aria-label="{esc(name)}">find archive</a>')


def bare_link(url: str) -> str:
    """A link as a reader names it: without scheme, www., GitHub's own address or a closing slash."""
    return re.sub(r"\Ahttps?://(?:www\.)?(?:github\.com/(?:advisories/(?=GHSA-))?)?|/\Z", "", url)


def link_path(url: str) -> str:
    """What follows a link's host: its path, query and fragment."""
    return re.sub(r"\Ahttps?://[^/?#]*", "", url)


def link_target(url: str) -> str:
    """The page a link stands for. A snapshot published in place of a lost
    original stands for that original."""
    capture = wayback_capture(url)
    return capture["original"] if capture else url


def poc_source(url: str) -> str:
    """Where a crowd-sourced link leads: its group on the page, and its source filter."""
    target = link_target(url)
    if re.match(r"https?://(?:www\.)?github\.com/(?:advisories|[^/?#]+/[^/?#]+/security/advisories)/GHSA-", target, re.I):
        return "GHSA"
    return "GitHub" if re.search(r"(?:^|\.)github(?:usercontent)?\.com\Z", link_host(target)) else "Other sites"


def link_identity(url: str) -> str:
    """The page a link stands for, whatever scheme, www. or port it carries."""
    target = link_target(url)
    host = link_host(target)
    return host + link_path(target) if host else target


def page_key(url: str) -> str:
    """The page a link opens: its address without http, www or a closing slash,
    with a repository in lower case and a raw file as its page."""
    host, path = re.match(r"(?:https?://)?(?:www\.)?([^/?#]*)(.*)\Z", url.replace("%40", "@"), re.I | re.S).groups()
    host = host.lower()
    if host == "raw.githubusercontent.com":
        host, path = "github.com", re.sub(r"\A(/[^/]+/[^/]+)/", r"\1/blob/", path)
    # Every anchor on a repository's front page is that one page.
    if host == "github.com":
        path = re.sub(r"\A(/[^/?#]+/[^/?#]+?)(?:\.git)?(?:/?#.*)?(?=[/?]|\Z)", lambda repo: repo[1].lower(), path, flags=re.I | re.S)
    return host + path.removesuffix("/")


def stands_for(url: str) -> set[str]:
    """The pages a listed link stands for: a snapshot also for its original, but
    not the original for a snapshot, which may be all that is left of it."""
    return {page_key(url), page_key(link_target(url))}


def listed_links(entry: dict) -> dict[str, list[str]]:
    """A CVE's links by where the index found them, each page once and rather
    under its source than among the crowd-sourced links."""
    seen: set[str] = set()
    return {field: [url for url in entry.get(field) or [] if page_key(url) not in seen and not seen.update(stands_for(url))]
            for field in (*(key for key, _ in SOURCES), "poc")}


def snapshot_page_identity(url: str) -> str:
    """Ignore fragments, GitHub repository casing and its optional root slash."""
    target = link_target(url)
    authority = AUTHORITY.match(target)
    if not authority or not authority[1]:
        return ""
    raw_host = authority[1].lower()
    host = re.sub(r"^www\.", "", raw_host)
    tail = link_path(target).split("#", 1)[0]
    path, separator, query = tail.partition("?")
    if raw_host in {"github.com", "www.github.com", "raw.githubusercontent.com"}:
        parts = path.split("/")
        parts[1:3] = [part.lower() for part in parts[1:3]]
        path = "/".join(parts)
    if re.fullmatch(r"github\.com(?::(?:80|443))?", host) and re.fullmatch(r"/[^/]+/[^/]+/", path):
        path = path[:-1]
    return host + path + separator + query


def decoded(path: str) -> str:
    """decodeURIComponent: a path with a malformed escape is shown as written."""
    if re.search(r"%(?![0-9A-Fa-f]{2})", path):
        return path
    try:
        return unquote(path, errors="strict")
    except UnicodeDecodeError:
        return path


def source_file(parent: str, original: str) -> dict | None:
    """The file a saved original is, when it belongs to the page at parent."""
    pinned = RAW_FILE.fullmatch(parent)
    repo = repo_of(parent) or (f"{pinned[1]}/{pinned[2]}".lower() if pinned else None)
    raw = RAW_FILE.fullmatch(original) if repo else None
    if raw:
        owner, name, commit, path = raw.groups()
        checked = f"{pinned[1]}/{pinned[2]}/{pinned[4]}/{path}" if pinned else path
        # A dot segment would resolve into another repository's files.
        if (f"{owner}/{name}".lower() != repo
                or any(not part or DOT_SEGMENT.fullmatch(part) for part in checked.split("/"))):
            return None
        return {"key": f"{commit}/{path}", "name": decoded(path), "commit": commit}
    report = REPORT_PAGE.match(parent) if link_host(parent) == "hackerone.com" else None
    saved = REPORT_JSON.fullmatch(original) if report else None
    return {"key": saved[1], "name": f"{saved[1]}.json", "commit": ""} if saved and saved[1] == report[1] else None


def saved_files(url: str, archives: dict, cve: str | None = None) -> list[dict]:
    """The saved files archives.json confirms for this exact link: valid
    captures, stamped as recorded, of files that belong to it. One capture per
    file, the latest, in a stable order."""
    record = archives.get(url)
    files = record.get("files") if isinstance(record, dict) else None
    found: dict = {}
    for file in files if isinstance(files, list) else ():
        if cve and isinstance(file, dict) and isinstance(file.get('cves'), list) and cve not in file['cves']:
            continue
        capture = wayback_capture(file.get("url")) if isinstance(file, dict) else None
        original = file.get("original") if capture else None
        if (not isinstance(original, str) or not original or capture["stamp"] != file.get("timestamp")
                or link_host(original) != link_host(capture["original"])
                or link_path(original) != link_path(capture["original"])):
            continue
        source = source_file(url, original)
        kept = found.get(source["key"]) if source else None
        if source and (not kept or kept["capture"]["stamp"] < capture["stamp"]):
            found[source["key"]] = {**source, "original": original, "capture": capture}
    return sorted(found.values(), key=lambda saved: saved["original"])


def shown_files(url: str, archives: dict, listed: frozenset | set = frozenset(), *, cve: str | None = None) -> list[dict]:
    """The saved files a link discloses. A snapshot in place of a lost original
    discloses that original's files; a file listed in a row of its own is not
    repeated."""
    return [saved for saved in saved_files(link_target(url), archives, cve)
            if link_identity(saved["original"]) not in listed]


def source_files(url: str, label: str, archives: dict, listed: frozenset | set = frozenset(), *, cve: str | None = None) -> str:
    """A link's saved files, disclosed beside its Wayback control. Each opens
    the capture of one file's bytes, so none stands for the whole source and
    none gets an archive control of its own."""
    files = shown_files(url, archives, listed, cve=cve)
    if not files:
        return ""
    count = f"{len(files)} file{'' if len(files) == 1 else 's'}"
    title = ("Wayback Machine captures of individual files at pinned commits, not a copy of the whole repository"
             if files[0]["commit"] else "Wayback Machine capture of the report JSON")
    # One file saved at several commits: the commit is what tells them apart.
    repeats = len({saved["name"] for saved in files}) < len(files)
    links = []
    for saved in files:
        date = capture_date(saved["capture"]["stamp"])
        commit = (saved["commit"] or "")[:7]
        what = (f"{saved['name']}, the report JSON" if not commit else f"{commit} {saved['name']}" if repeats
                else f"{saved['name']} at commit {commit}")
        links.append(f'<a href="{esc(saved["capture"]["url"])}" target="_blank" rel="nofollow noopener" '
                     f'title="{esc(f"Wayback Machine capture of {what}, {date}")}" '
                     f'aria-label="{esc(f"{what} of {label}, Wayback Machine capture {date}")}">{f"<span>{esc(commit)}</span> " if repeats and commit else ""}{esc(saved["name"])}</a>')
    # The count sizes the room the open list takes, so nothing beside it moves.
    return (f'<details class="sources" style="--files:{len(files)}" data-sources="{esc(url)}">'
            f'<summary title="{title}" aria-label="{esc(f"{count} saved from {label}")}">{count}</summary>'
            f'<div class="sources-list">{"".join(links)}</div></details>')


def page_lastmod(entry: dict, data: dict) -> str:
    """Bootstrap date before a page has a published content fingerprint: the record's own."""
    stamps = (entry.get("modified") or "", entry.get("published") or "")
    return max((s for s in stamps if len(s) == 10), default=data["today"])


def previous_page_state() -> dict:
    """Use the last successful deployment, including across fresh CI checkouts.

    A missing manifest bootstraps an existing or new site. Other failures stop
    the build rather than silently discarding the dates we already published.
    """
    stamp = int(datetime.now(timezone.utc).timestamp())
    url = f"{SITE}/{PAGE_STATE}?build={stamp}"
    try:
        with request.urlopen(url, timeout=30) as response:
            payload = json.load(response)
    except error.HTTPError as problem:
        if problem.code == 404:
            return {}
        raise
    if payload.get("version") != 1 or not isinstance(payload.get("pages"), dict):
        raise ValueError("Invalid published page-state manifest")
    return payload["pages"]


def digest(payload: object) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def tracked_state(key: str, payload: object, today: str, fallback: str, previous: dict,
                  legacy=None, changed: set | None = None) -> list[str]:
    fingerprint = digest(payload)
    old = previous.get(key)
    if old is not None:
        if not isinstance(old, list) or len(old) != 2:
            raise ValueError(f"Invalid published content date for {key}")
        date.fromisoformat(old[1])
        if old[0] == fingerprint or (legacy is not None and old[0] == digest(legacy())):
            return [fingerprint, old[1]]
    if changed is not None:
        changed.add(key)
    return [fingerprint, today if previous else fallback]


def changed_pages(changed: set, states: dict, previous: dict) -> list[str]:
    """What search engines should hear of: pages that are new or gone, then pages
    that say something new, the newest CVEs first. Nothing on a first build."""
    if not previous:
        return []
    gone = previous.keys() - states.keys()

    def order(name: str) -> tuple:
        return name in previous and name in states, *(-int(number) for number in re.findall(r"\d+", name))

    return sorted(changed | gone, key=order)[:CHANGED_LIMIT]


def content_state(entry: dict, data: dict, previous: dict) -> list[str]:
    """Track significant content: the record, every link, CVSS, advisories,
    Nuclei, KEV and the Wayback snapshots and saved files the page links.

    Daily EPSS fluctuations, star counts, repository pushes and site-wide totals
    are deliberately excluded; they are not a new exploit, assessment, or
    vulnerability record.
    """
    cid = entry["cve"]
    meta = data["meta"].get(cid) or {}
    payload = {"entry": entry, "cvss": meta.get("cvss"), "advisories": meta.get("advisories"),
               "nuclei": data["nuclei"].get(cid), "kev": data["kev"].get(cid)}
    # Only what the page renders, and only on pages that link a snapshot or a
    # saved file, so every other page keeps the fingerprint and date it was
    # published with.
    archives = data.get("archives") or {}
    links = [url for field in ("poc", *(key for key, _ in SOURCES)) for url in entry.get(field) or []]
    snapshots = {url: [capture["url"], capture["stamp"]] for url in links
                 if (capture := confirmed_snapshot(url, archives, cid))}
    if snapshots:
        payload["archives"] = snapshots
    listed = frozenset(map(link_identity, links))
    files = {url: [[saved["original"], saved["capture"]["url"], saved["capture"]["stamp"]] for saved in shown]
             for url in links if (shown := shown_files(url, archives, listed, cve=cid))}
    if files:
        payload["files"] = files

    def legacy() -> dict:
        # Manifests published while pushes were fingerprinted still match, so they keep their dates.
        repos = data.get("repo_meta") or {}
        pushed = {repo: stored[1] for url in entry.get("poc") or []
                  if (repo := repo_of(url)) and (stored := repos.get(repo)) and len(stored) > 1}
        return {**payload, "pushed": pushed}

    return tracked_state(cid, payload, data["today"], page_lastmod(entry, data), previous, legacy, data.get("changed"))


def by_number(cid: str) -> tuple[int, int]:
    _, year, number = cid.split("-")
    return int(year), int(number)


def ring(members: set) -> dict[str, list[str]]:
    """For each member the ones that follow it, from the first again after the
    last, so that every page of a ring is linked equally often."""
    listed = sorted(members, key=by_number)
    return {cid: (listed[at + 1:] + listed[:at])[:RELATED] for at, cid in enumerate(listed)}


def build_related(cves: list) -> dict[str, list[str]]:
    """CVEs that share the author of an exploit."""
    owners = {entry["cve"]: list(dict.fromkeys(filter(None, map(owner_of, entry.get("poc") or [])))) for entry in cves}
    works = defaultdict(set)
    for cid, names in owners.items():
        for name in names:
            works[name].add(cid)
    # An author with hundreds of PoCs relates nothing in particular.
    rings = {name: ring(cids) for name, cids in works.items() if 1 < len(cids) <= 40}
    related = {cid: list(dict.fromkeys(other for name in names if name in rings for other in rings[name][cid]
                                       if other != cid))[:RELATED] for cid, names in owners.items()}
    return {cid: others for cid, others in related.items() if others}


def build_same_product(cves: list, related: dict) -> dict[str, tuple[str, list[str]]]:
    """The product a CVE is in, and other CVEs in it that related does not name.

    A record lists vendors and products apart, so with two vendors nobody can say
    whose product is whose. The first product stands for all of them, spelled as
    most records spell it."""
    keys, spelled = {}, defaultdict(Counter)
    for entry in cves:
        vendors = [name.lower() for name in entry.get("vendor") or [] if name.lower() not in NO_NAME]
        product = next(iter(entry.get("product") or []), "")
        if len(vendors) == 1 and product and product.lower() not in NO_NAME:
            key = keys[entry["cve"]] = vendors[0], product.lower()
            spelled[key][product] += 1
    members = defaultdict(set)
    for cid, key in keys.items():
        members[key].add(cid)
    rings = {key: ring(cids) for key, cids in members.items() if len(cids) > 1}
    found = {cid: (spelled[key].most_common(1)[0][0], [other for other in rings[key][cid] if other not in related.get(cid, ())])
             for cid, key in keys.items() if key in rings}
    return {cid: (product, others) for cid, (product, others) in found.items() if others}


def link_rows(urls: list, repo_meta: dict, *, trusted: bool = False, collection: bool = False,
              archives: dict | None = None, listed: frozenset = frozenset(), cve: str | None = None) -> list[str]:
    """One row per source link, ranked by its repository's stars.

    The repository list is crowd-sourced: anyone can publish a repository named
    after a CVE and land in it, so those stay nofollow. Nuclei, ExploitDB,
    Metasploit, Vulhub and the CVE and NVD records are curated destinations the
    index deliberately vouches for, and Google's guidance is to leave a link
    unqualified when the association is intended.

    Stars and push dates describe the repository, including for file links.
    Artifact release and update dates are kept separate on the homepage.

    Each row also offers the Wayback Machine, and discloses its saved files
    other than those in listed, which have rows of their own. A snapshot
    published in place of a lost original is named, ranked and measured as
    that original, and its link opens the snapshot.
    """
    rel = "noopener" if trusted else "nofollow noopener"
    archives = archives or {}
    rows = []

    def rank(url: str) -> tuple:
        source = link_target(url)
        meta = repo_meta.get(repo_of(source) or "")
        return -(meta[0] if meta else -1), source.lower()

    def file_name(url: str) -> tuple:
        target = link_target(url)
        return page_key(target).split("/")[1:3], decoded(urlsplit(target).path.rstrip("/").rsplit("/", 1)[-1])

    names = list(map(file_name, urls))
    for url in sorted(urls, key=rank):
        source, capture = link_target(url), wayback_capture(url)
        repository = repo_of(source)
        parts = [part for part in urlsplit(source).path.split("/") if part]
        place = re.sub(r"\.git\Z", "", "/".join(parts[:2]), flags=re.I)
        inside = repository and parts[2:3] in ([], ["blob"], ["tree"])
        path = artifact_label(source, names.count(file_name(url)) > 1) if trusted or inside else ""
        host = ""
        if path and trusted:
            label, host = path, f'<span class="poc-tag">{esc(place)}</span>' if collection else ""
        # A linked file is the PoC, not just its repository. Its path keeps two
        # files of one repository distinct; the branch or commit names neither.
        elif inside:
            label = "/".join(filter(None, (place, path)))
        else:
            label = re.sub(r"\Aexploit-db\.com/exploits/", "EDB-", bare_link(source))
        meta = repo_meta.get(repository or "")
        cells = (f'<span class="poc-stars">{star_cell(meta[0])}</span>'
                 f'<span class="poc-age" title="Last push">{esc(meta[1])}</span>' if meta else "")
        rows.append(
            f'<li><span class="poc-name"><a href="{esc(url)}" rel="{rel}" target="_blank"{archived_name(label, capture)}>'
            f'{esc(label)}</a>{host}</span><div class="poc-archive">{archive_link(url, label, archives, cve)}'
            f'{source_files(url, label, archives, listed, cve=cve)}</div>{cells}</li>'
        )
    return rows


def row_list(rows: list[str]) -> str:
    """A ranked list, with everything past the first rows folded into the page."""
    listed = f'<ul class="cve-links">{"".join(rows[:OPEN_ROWS])}</ul>'
    if len(rows) <= OPEN_ROWS:
        return listed
    return (f'{listed}<details class="rest"><summary>{len(rows) - OPEN_ROWS:,} more</summary>'
            f'<ul class="cve-links">{"".join(rows[OPEN_ROWS:])}</ul></details>')


def advisory_rows(advisories: dict) -> list[str]:
    """CVE references, naming those that are a vendor's word, a patch or an advisory."""
    rows = []
    for url in sorted(advisories, key=str.lower):
        tags = list(dict.fromkeys(map(str, advisories[url])))
        advisory = any(tag in ADVISORY_TAGS for tag in tags)
        tag = "Vendor" if "Vendor Advisory" in tags else "Patch" if "Patch" in tags else "Advisory" if advisory else ""
        rel = "noopener" if tag else "nofollow noopener"
        kind = f'<span title="{esc(", ".join(tags))}">{tag}</span>' if tag else ""
        rows.append(f'<li><a href="{esc(url)}" rel="{rel}" target="_blank">{esc(bare_link(url))}</a>{kind}</li>')
    return rows


def head(title: str, description: str, path: str, *, kind: str = "website", extra: str = "") -> str:
    """Everything above the body of a CVE or browse page."""
    url = f"{SITE}/{path}"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>{esc(title)}</title>
<meta name="description" content="{esc(description)}"/>
<meta name="robots" content="index, follow, max-image-preview:large"/>
<link rel="canonical" href="{url}"/>
<meta property="og:type" content="{kind}"/>
<meta property="og:site_name" content="{BRAND}"/>
<meta property="og:title" content="{esc(title)}"/>
<meta property="og:description" content="{esc(description)}"/>
<meta property="og:url" content="{url}"/>
<meta property="og:image" content="{SITE}/social-card.png"/>
<meta property="og:image:width" content="1280"/>
<meta property="og:image:height" content="640"/>
<meta name="twitter:card" content="summary_large_image"/>
{assets()}{extra}
</head>
<body>
{header()}
"""


def schema(*blocks: str) -> str:
    return "".join(f'\n<script type="application/ld+json">{block}</script>' for block in blocks)


# The reader's choice of light or dark, set before the page is drawn. page.js does the rest.
THEME = ('<script>try{let t=localStorage.theme;if(t=="light"||t=="dark")'
         'document.documentElement.dataset.theme=t}catch{}</script>')


def assets() -> str:
    return (f'{THEME}\n<link rel="icon" href="{asset_url("favicon.ico")}"/>\n'
            f'<link rel="preload" href="{FONT}" as="font" type="font/woff2" crossorigin/>\n'
            f'<link rel="stylesheet" href="{asset_url("style.css")}"/>')


def header(home: bool = False) -> str:
    """The bar every page opens with. The homepage carries its search below it,
    and reaches its own sections without leaving that search."""
    brand = f'<a class="brand" href="/">{BRAND}</a>'
    search = "" if home else """<form class="find" role="search" action="/" method="get" autocomplete="off">
<input type="search" name="q" spellcheck="false" placeholder="CVE, vendor, product" aria-label="Search CVE, vendor, product or keyword"/>
<button type="submit">Search</button>
</form>
"""
    return f"""<header class="wrap top">
{f"<h1>{brand}</h1>" if home else brand}
{search}<nav aria-label="Site"><a href="{"" if home else "/"}#years">Years</a><a href="{REPO}">GitHub</a><button type="button" class="shade" aria-label="Dark mode"></button></nav>
</header>
<script src="{asset_url("page.js")}" async></script>"""


def footer(home: bool = False) -> str:
    """The same line on every page. The sponsor link shows only when the
    workflow confirms a public profile."""
    sponsor = f'<a href="{SPONSOR}">Sponsor</a>' if os.environ.get("POCINDEX_SPONSORS_ENABLED") == "true" else ""
    return (f'<footer class="wrap foot"><a href="/">{BRAND}</a><a href="{"" if home else "/"}#sources">Sources</a>'
            f'<a href="{REPO}">GitHub</a>{sponsor}</footer>')


def tenths(value: float) -> str:
    """One decimal, rounded half up from the exact binary value. Python's own
    format prints 8.25 as 8.2."""
    return str(Decimal(value).quantize(Decimal("0.1"), ROUND_HALF_UP))


def listing(names: list[str]) -> str:
    """GitHub, Metasploit and Nuclei."""
    return " and ".join(filter(None, (", ".join(names[:-1]), names[-1])))


def score_cell(score: object, kev: object, word: str = "") -> str:
    """A CVSS score as the lists show it, with what CISA knows about the CVE."""
    known = isinstance(score, (int, float))
    text = f"{tenths(score)}{f' {word}' if word else ''}" if known else ""
    flagged = '<span class="kev">Exploited</span>' if kev else ""
    return f'<span class="score{" is-high" if known and score >= 9 else ""}">{text}{flagged}</span>'


def page(entry: dict, data: dict) -> str:
    cid = entry["cve"]
    desc = prose(entry.get("desc"))
    links = listed_links(entry)
    rows = (data["meta"].get(cid) or {}).get("cvss") or []
    cvss = canonical_cvss(rows)
    ep = data["epss"].get(cid)
    flagged = data["kev"].get(cid)
    tpl = data["nuclei"].get(cid)

    # Count all listed sources, including entries without a GitHub repository.
    total = sum(map(len, links.values()))
    count = f"{total:,} public PoC exploit" + ("" if total == 1 else "s")
    # The record's own title names the product and the flaw, which is what a
    # query says and what the description often leaves for the second line. Half
    # of the records have none; their description begins with it instead.
    headline = " ".join((entry.get("title") or "").split())
    about = headline or ("" if PENDING_DESCRIPTION in desc else MARKERS.sub("", desc, 1) if MARKERS.match(desc) else desc)
    title = f"{cid}: {count}. {short(about, 110)} | {BRAND}" if about else f"{cid}: {count} | {BRAND}"
    url = f"{SITE}/{cid}"
    products = (entry.get("product") or [])[:6]
    # A vendor whose name a product starts with is named there already.
    vendors = [vendor for vendor in (entry.get("vendor") or [])[:3]
               if not any(f"{product} ".lower().startswith(f"{vendor} ".lower()) for product in products)]
    affected = [esc(name) for name in dict.fromkeys([*vendors, *products])]

    score, word = rating(rows, tpl)
    verdict = [f'<p class="rating">{f"{tenths(score)} " if score is not None else ""}{esc(word.capitalize())}</p>'] if word else []
    if flagged:
        verdict.append(f'<p class="kev">Exploited in the wild{", ransomware" if flagged[1] else ""}</p>')

    facts = []
    if ep:
        # Rounding must not turn a likelihood into a certainty.
        facts.append(("EPSS", f"{min(ep[0], .9999) * 100:.2f}%, {ordinal(min(int(ep[1] * 100 + .5), 99))} percentile"))
    if affected:
        facts.append(("Affected", (", " if len(affected) < 3 else "</dd><dd>").join(affected)))
    assessments = unique_cvss(rows)
    for row in assessments:
        # Who scored it, so two surviving rows read as two opinions. A single
        # one is the rating above already, so only its vector is left to say.
        vector = vector_text(row[3])
        facts.append((" ".join(filter(None, ("CVSS", esc(row[0]), esc(assessor(row))))),
                      f'<code class="only">{vector}</code>' if vector and len(assessments) == 1
                      else f"{tenths(row[1])} {esc(str(row[2]).capitalize())}{f'<code>{vector}</code>' if vector else ''}"))
    if tpl and not cvss and word:
        facts.append(("Rated by", "Nuclei template"))
    if tpl and tpl.get("cwe"):
        facts.append(("Weakness", esc(tpl["cwe"])))
    if flagged:
        facts.append(("Added to CISA KEV", esc(flagged[0])))
    if entry.get("published"):
        facts.append(("Published", esc(entry["published"])))
    elif entry.get("poc_observed"):
        facts.append(("PoC observed", esc(entry["poc_observed"])))
    if entry.get("modified"):
        facts.append(("Updated", esc(entry["modified"])))
    facts.append(("Official records", '<span class="records">'
                  f'<a href="https://www.cve.org/CVERecord?id={cid}" rel="noopener" target="_blank">CVE.org</a>'
                  f'<a href="https://nvd.nist.gov/vuln/detail/{cid}" rel="noopener" target="_blank">NVD</a></span>'))

    # Links with a row of their own here; no row's saved files repeat them.
    linked = [link for listed in links.values() for link in listed]
    shared = {"archives": data.get("archives"), "listed": frozenset(map(link_identity, linked)), "cve": cid}
    groups = [(name, link_rows(links[key], data["repo_meta"], trusted=True, collection=key == "collections", **shared))
              for key, name in SOURCES]
    groups += [(name, link_rows([link for link in links["poc"] if poc_source(link) == name], data["repo_meta"], **shared))
               for name in ("GitHub", "GHSA", "Other sites")]
    groups = [(name, listed) for name, listed in groups if listed]
    # A search result shows it below the title, so it says what the title does
    # not: where the exploits are, and how bad the flaw is.
    sources = sorted((name for name, _ in groups), key=lambda name: (name == "Other sites", name != "GitHub"))
    sources = [name if name not in ("Collections", "Other sites") else name.lower() for name in sources]
    known = ", ".join(filter(None, (f"CVSS {tenths(score)}" if score is not None else "",
                                    "exploited in the wild" if flagged else "")))
    meta_desc = short(". ".join(filter(None, (
        count + (f" from {listing([*sources[:3], *(['more'] if sources[3:] else [])])}" if sources not in ([], ["other sites"]) else ""),
        known[:1].upper() + known[1:], headline, desc))), 155)
    exploits = "".join(
        f'<section class="group"><h3>{name}{f" <span>{len(listed):,}</span>" if len(groups) > 1 else ""}</h3>'
        f"{row_list(listed)}</section>" for name, listed in groups)

    advisories: dict[str, tuple[str, list]] = {}
    named = set().union(*map(stands_for, linked))
    for row in (data["meta"].get(cid) or {}).get("advisories") or []:
        if row and (key := page_key(row[0])) not in named:
            advisories.setdefault(key, (row[0], []))[1].extend(row[1] if len(row) > 1 and isinstance(row[1], list) else [])
    # A search result opens this section in place.
    references = (f'<section id="references"><h2>{len(advisories):,} CVE reference{"" if len(advisories) == 1 else "s"}</h2>'
                  f"{row_list(advisory_rows(dict(advisories.values())))}</section>" if advisories else "")
    titles = data.get("titles") or {}
    product, same = (data.get("same_product") or {}).get(cid) or ("", ())
    more = "".join(
        f'<h2>{esc(heading)}</h2><ul class="cve-related">'
        + "".join(f'<li><a href="/{other}"><b>{other}</b> {esc(short(titles.get(other, ""), 90))}</a></li>' for other in others)
        + "</ul>" for heading, others in ((f"More in {short(product, 60)}", same), ("More by these authors", data["related"].get(cid))) if others)

    # dateModified is the page's content date, also used by the sitemap. The
    # texts are on the page already, and 88,000 copies of them take 60 MB.
    ld = json_ld({
        "@context": "https://schema.org",
        "@type": "WebPage",
        "name": f"{cid} proof-of-concept exploits",
        "url": url,
        "dateModified": data["lastmod"][cid],
        "about": {"@type": "Thing", "name": cid, "sameAs": [
            f"https://www.cve.org/CVERecord?id={cid}", f"https://nvd.nist.gov/vuln/detail/{cid}"]},
    })

    year, block = block_of(cid)
    trail = breadcrumbs((f"CVE-{year}", year), (f"CVE-{year}-{block}", f"CVE-{year}-{block}"), (cid, cid))

    return f"""{head(title, meta_desc, cid, kind="article", extra=schema(ld, trail))}
<main class="wrap cve-page">
<div class="cve-head">
{crumbs(year, f"CVE-{year}-{block}")}
<h1 class="line">{cid}</h1>
{f'<p class="lead">{esc(headline)}</p>' if headline else ""}
</div>
<aside>
{f'<div class="verdict">{"".join(verdict)}</div>' if verdict else ""}
<dl class="facts">{"".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in facts)}</dl>
</aside>
<div class="cve-body">
{f'<p class="cve-desc">{esc(desc)}</p>' if desc.strip().removesuffix(".") != headline.removesuffix(".") else ""}
<h2>{total:,} public exploit{"" if total == 1 else "s"}</h2>
{exploits}
{references}
{more}
</div>
</main>
{footer()}
</body>
</html>
"""


def block_of(cid: str) -> tuple[str, str]:
    """The year and the thousand-block a CVE id falls in: CVE-2024-3400 is 2024, 3xxx."""
    _, year, number = cid.split("-", 2)
    return year, f"{int(number) // 1000}xxx"


def breadcrumbs(*pages: tuple[str, str]) -> str:
    """The way from the homepage to a page, for search engines: name and address of each."""
    return json_ld({
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [{"@type": "ListItem", "position": at, "name": name, "item": f"{SITE}/{path}"}
                            for at, (name, path) in enumerate(((BRAND, ""), *pages), 1)],
    })


def crumbs(*pages: str) -> str:
    """The browse pages above this one, nearest last."""
    return f'<nav class="crumbs" aria-label="Browse">{"".join(f"""<a href="/{page}">{page}</a>""" for page in pages)}</nav>'


def year_links(counts: dict[str, int], current: str = "") -> str:
    """Every year, newest first: with its count, or with the one being read marked."""
    return "".join(
        f'<a href="/{year}" aria-current="page">{year}</a>' if year == current
        else f'<a href="/{year}">{year}</a>' if current
        else f'<a href="/{year}">{year} <span>{count:,}</span></a>'
        for year, count in sorted(counts.items(), reverse=True))


def hub_page(title: str, description: str, path: str, trail: str, body: str) -> str:
    return f"""{head(title, description, path, extra=schema(trail))}
<main class="wrap">
{body}
</main>
{footer()}
</body>
</html>
"""


def earlier_year(year: str, blocks: list, ordered: list) -> str:
    """A year page as it was fingerprinted before that covered data only, so
    that the change of design did not date it. Goes once no manifest has it."""
    rows = "".join(
        f'<li><a href="/CVE-{year}-{block}">CVE-{year}-{int(block[:-3]) * 1000:04d} to {int(block[:-3]) * 1000 + 999:04d}</a>'
        f'<span class="hub-count">{count:,} CVEs</span></li>' for block, count in blocks)
    at = ordered.index(year)
    neighbours = [f'<a href="/{other}">{other}</a>' for other in (*ordered[max(at - 1, 0):at], *ordered[at + 1:at + 2])]
    return (f'<nav class="crumbs" aria-label="Browse"><a href="/">all years</a><span>/</span>{year}</nav>'
            f"<h1>CVE-{year}</h1>"
            f'<p class="cve-desc">{sum(count for _, count in blocks):,} CVEs with public proof-of-concept exploits, '
            f'in {len(blocks)} blocks of a thousand ids.</p>'
            f'<ul class="hub-list hub-blocks">{rows}</ul>'
            + (f'<p class="hub-neighbours">{" · ".join(neighbours)}</p>' if neighbours else ""))


def link_count(entry: dict) -> int:
    return sum(map(len, listed_links(entry).values()))


def exploit_count(count: int) -> str:
    return f'{count:,} CVE{"" if count == 1 else "s"} with public exploits'


def hub_pages(cves: list, data: dict) -> dict:
    """Link every CVE through its year and thousand-ID block.

    A page is dated by what it lists: the CVEs of a block with their titles,
    scores, known exploitation and exploit counts, the blocks of a year with
    their sizes. Its markup and its links to neighbouring pages do not count.
    """
    blocks: dict = defaultdict(list)
    for entry in cves:
        blocks[block_of(entry["cve"])].append(entry)
    years: dict = defaultdict(list)
    for (year, block), entries in sorted(blocks.items(), key=lambda item: int(item[0][1][:-3])):
        years[year].append((block, len(entries)))
    totals = {year: sum(count for _, count in listed) for year, listed in years.items()}
    pages = {}
    lastmod = {}
    states = {}
    previous = data.get("previous", {})

    for (year, block), entries in blocks.items():
        entries.sort(key=lambda e: int(e["cve"].split("-")[2]))
        low = int(block[:-3]) * 1000
        name = f"CVE-{year}-{block}"
        listed = []
        for entry in entries:
            score, _ = rating((data.get("meta", {}).get(entry["cve"]) or {}).get("cvss"), data.get("nuclei", {}).get(entry["cve"]))
            listed.append([entry["cve"], short(entry.get("title") or entry.get("desc") or "", 140),
                           score, bool(data["kev"].get(entry["cve"])), link_count(entry)])
        rows = "".join(
            f'<li><a class="entry" href="/{cid}"><b>{cid}</b><span>{esc(text)}</span></a>{score_cell(score, flagged)}'
            f'<span class="count">{count:,}</span></li>' for cid, text, score, flagged, count in listed)
        title = f"CVE-{year}-{low:04d} to CVE-{year}-{low + 999:04d}: {len(entries):,} CVEs with public PoC exploits"
        description = (f"{len(entries):,} CVEs from CVE-{year}-{low:04d} to CVE-{year}-{low + 999:04d} "
                       "with public proof-of-concept exploits, with PoC counts and known-exploited status.")
        order = [other for other, _ in years[year]]
        at = order.index(block)
        around = "".join(f'<a href="/CVE-{year}-{other}" rel="{rel}">CVE-{year}-{other}</a>'
                         for rel, near in (("prev", order[at - 1:at]), ("next", order[at + 1:at + 2])) for other in near)
        pages[f"{name}.html"] = hub_page(title, description, name, breadcrumbs((f"CVE-{year}", year), (name, name)), f"""{crumbs(year)}
<h1 class="line">{name}</h1>
<p class="lead">{exploit_count(len(entries))}</p>
<div class="list-head"><span>CVE</span><span></span><span>CVSS</span><span>Exploits</span></div>
<ol class="block-list">{rows}</ol>
<nav class="pager" aria-label="Neighbouring blocks">{around}</nav>""")
        fallback = max(data["lastmod"].get(e["cve"], "") for e in entries) or data["today"]
        states[name] = tracked_state(name, [title, description, listed], data["today"], fallback, previous,
                                     changed=data.get("changed"))
        lastmod[name] = states[name][1]

    for year, listed in years.items():
        count = totals[year]
        title = f"CVE-{year}: {count:,} CVEs with public PoC exploits"
        description = f"Every {year} CVE with a public proof-of-concept exploit, {count:,} in all, grouped by id."
        rows = "".join(f'<li><a href="/CVE-{year}-{block}"><span class="wide">CVE-{year}-</span>{block}</a><span>{size:,}</span></li>'
                       for block, size in listed)
        pages[f"{year}.html"] = hub_page(title, description, year, breadcrumbs((f"CVE-{year}", year)), f"""<h1 class="line">{year}</h1>
<p class="lead">{exploit_count(count)}</p>
<nav class="years" aria-label="Years">{year_links(totals, year)}</nav>
<ol class="blocks">{rows}</ol>""")
        fallback = max(lastmod[f"CVE-{year}-{block}"] for block, _ in listed)
        states[year] = tracked_state(
            year, [title, description, listed], data["today"], fallback, previous,
            lambda: [title, f"{description[:-1]} with PoC counts and known-exploited status.",
                     earlier_year(year, listed, sorted(key for key in previous if key.isdigit()))],
            data.get("changed"))
        lastmod[year] = states[year][1]

    return {"pages": pages, "lastmod": lastmod, "states": states}


def utc_day(value: object) -> str:
    """UTC date of an ISO date or timestamp; a time without a zone is UTC. Empty
    when there is no readable date."""
    if not isinstance(value, str) or not re.match(r"\d{4}-\d{2}-\d{2}", value):
        return ""
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return ""
    return (moment.astimezone(timezone.utc) if moment.tzinfo else moment).date().isoformat()


def star_label(stars: int) -> str:
    """1,234 stars as 1.2k."""
    return str(stars) if stars < 1000 else f"{tenths(stars / 1000)}k"


def star_cell(stars: int | None) -> str:
    """Nothing for a repository without stars, or one nobody has measured."""
    return f'{star_label(stars)} <span class="star">★</span>' if stars else ""


def trend_age(value: object, now: datetime) -> str:
    """Relative age and exact UTC tooltip. ago in logic.js keeps the age up to date."""
    if not utc_day(value):
        return '<span class="trend-age"></span>'
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    moment = moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)
    day_only = len(value) == 10
    seconds = max(0, (now - moment).total_seconds())
    label = ""
    if day_only:
        count, unit = max(0, (now.astimezone(timezone.utc).date() - moment.date()).days), "day"
        if not count:
            label = "today"
    elif seconds < 60:
        label = "just now"
    elif seconds < 3600:
        count, unit = int(seconds // 60), "minute"
    elif seconds < 86400:
        count, unit = int(seconds // 3600), "hour"
    else:
        count, unit = int(seconds // 86400), "day"
    if not label:
        label = f"{count:,} {unit}{'' if count == 1 else 's'} ago"
    iso = value if day_only else moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    title = f"{value} UTC (time unavailable)" if day_only else iso.replace("T", " ").replace("Z", " UTC")
    return f'<time class="trend-age" datetime="{iso}" title="{title}">{label}</time>'


def trend_rows(items: object, landed: bool, now: datetime | None = None) -> str:
    """A front-page list in feed order. Just landed is dated by first release,
    Trending by latest artifact commit."""
    now = now or datetime.now(timezone.utc)
    if not isinstance(items, list):
        return '<div class="empty">This list is unavailable.</div>'
    rows = []
    for item in items[:TREND_ROWS]:
        url = str(item.get("url") or "")
        # A snapshot listed in place of a lost original goes by the original's name.
        source = link_target(url)
        repository = repo_of(source)
        stars = item.get("stars") if repository else None
        name = (re.sub(r"\.git\Z", "", "/".join(urlsplit(source).path.split("/")[1:3]), flags=re.I) if repository
                else bare_link(source))
        # Several files of one repository can be listed; each needs its own name.
        about = item.get("about") or (item.get("name") if repository and item.get("artifact") else "")
        about = "" if about == name.rpartition("/")[2] else about
        entry = f'<b>{esc(item.get("cve"))}</b><span>{esc(item.get("title"))}</span>'
        entry = (f'<a class="entry" href="{esc(item["page"])}">{entry}</a>' if item.get("page")
                 else f'<span class="entry">{entry}</span>')
        rows.append(
            f'<div class="trend-row">{entry}{score_cell(item.get("cvss"), item.get("kev"))}<span class="trend-poc">'
            f'<a class="trend-name" href="{esc(url)}" target="_blank" rel="nofollow noopener"'
            f"{archived_name(name, wayback_capture(url))}>{esc(name)}</a>"
            f'{f"""<span class="trend-about">{esc(about)}</span>""" if about else ""}</span>'
            f'<span class="trend-stars">{star_cell(stars)}</span>'
            f'{trend_age(item.get("released" if landed else "pushed"), now)}</div>'
        )
    empty = "No recent releases." if landed else "No trending entries."
    return "".join(rows) or f'<div class="empty">{empty}</div>'


def homepage(cves: list, kev: dict, trending: dict, now: datetime | None = None) -> str:
    """Publish the same content before JavaScript or a crawler render runs."""
    indexed = {entry["cve"] for entry in cves}
    if trending["with_pocs"] != len(indexed) or trending["total_cves"] < len(indexed):
        raise ValueError("Homepage counts disagree with the searchable corpus")
    generated = datetime.fromisoformat(trending["generated"].replace("Z", "+00:00"))
    if generated.tzinfo is None or generated.utcoffset() is None:
        raise ValueError("Homepage build time has no timezone")
    full = trending.get("refreshed")
    refreshed = datetime.fromisoformat(full.replace("Z", "+00:00")) if full else None
    if refreshed and (refreshed.tzinfo is None or refreshed.utcoffset() is None or refreshed > generated):
        raise ValueError("Invalid homepage full refresh time")

    website = {
        "@context": "https://schema.org",
        "@type": "WebSite",
        "@id": f"{SITE}/#website",
        "name": BRAND,
        "alternateName": ["pocindex", host()],
        "url": f"{SITE}/",
        "description": DESCRIPTION,
        "sameAs": REPO,
    }
    moment = (refreshed or generated).astimezone(timezone.utc)
    with open(os.path.join(ROOT, "templates", "index.html"), encoding="utf-8") as handle:
        template = Template(handle.read())
    return template.substitute(
        brand=esc(BRAND), title=esc(TITLE), description=esc(DESCRIPTION), site=esc(SITE), assets=assets(),
        header=header(home=True), footer=footer(home=True), script_url=asset_url("logic.js"), website_schema=json_ld(website),
        with_pocs=f"{len(indexed):,}", kev=f"{len(kev):,}", built=esc(trending["generated"]),
        landed=trend_rows(trending.get("landed"), True, now), trending=trend_rows(trending.get("items"), False, now),
        refreshed=f'index {"refreshed" if refreshed else "built"} <time datetime="{moment.isoformat(timespec="seconds")}">{moment:%Y-%m-%d %H:%M} UTC</time>',
        years=year_links(Counter(cid.split("-")[1] for cid in indexed)),
        credits="".join(f"<div><h3>{esc(kind)}</h3>" + "".join(f'<a href="{esc(url)}">{esc(name)}</a>' for name, url in sources)
                        + "</div>" for kind, sources in CREDITS),
    )


def not_found() -> str:
    """The 404, rendered from the same constants as every other page. An address
    that names a CVE says so: the index holds only those with a public exploit."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Page not found | {BRAND}</title>
<meta name="robots" content="noindex, follow"/>
{assets()}
</head>
<body>
{header()}
<main class="wrap">
<h1 class="line">Page not found</h1>
<div class="unlisted" hidden>
<p class="lead">No public exploit in the index</p>
<p class="records"><a data-record="https://www.cve.org/CVERecord?id=">CVE.org</a> <a data-record="https://nvd.nist.gov/vuln/detail/">NVD</a></p>
</div>
</main>
{footer()}
<script>
(() => {{
  // The ids is_valid_cve accepts, as the whole path.
  const [, named] = /^\\/(CVE-(?:1999|20\\d\\d|2100)-(?:\\d{{4}}|[1-9]\\d{{4,}}))\\/?$/i.exec(location.pathname) || [];
  if (!named) return;
  const cve = named.toUpperCase();
  if (location.pathname !== '/' + cve) {{ location.replace('/' + cve); return; }}
  document.title = cve + ' | {BRAND}';
  document.querySelector('h1').textContent = cve;
  document.querySelector('.unlisted').hidden = false;
  for (const link of document.querySelectorAll('[data-record]')) link.href = link.dataset.record + cve;
}})();
</script>
</body>
</html>
"""


def main() -> int:
    asset_url.cache_clear()
    cves = load("CVE_list.json")
    data = {
        "meta": load("cve_metadata.json"),
        "epss": load("epss.json"),
        "kev": load("kev.json"),
        "nuclei": load("nuclei.json"),
        "repo_meta": load("repo_meta.json"),
        "archives": load_optional("archives.json"),
        "today": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    }
    data["related"] = build_related(cves)
    data["same_product"] = build_same_product(cves, data["related"])
    data["changed"] = set()
    data["titles"] = {entry["cve"]: entry.get("title") or entry.get("desc") or "" for entry in cves}
    previous = previous_page_state()
    data["previous"] = previous
    states = {entry["cve"]: content_state(entry, data, previous) for entry in cves}
    lastmod = {cid: state[1] for cid, state in states.items()}
    data["lastmod"] = lastmod

    written = 0
    for entry in cves:
        cid = entry["cve"]
        with open(os.path.join(DOCS, f"{cid}.html"), "w", encoding="utf-8") as handle:
            handle.write(page(entry, data))
        written += 1

    hubs = hub_pages(cves, data)
    for name, markup in hubs["pages"].items():
        with open(os.path.join(DOCS, name), "w", encoding="utf-8") as handle:
            handle.write(markup)
    lastmod.update(hubs["lastmod"])
    states.update(hubs["states"])

    # The sitemap has to quote the same date the page does, so it is computed
    # once here and handed to build_seo.py rather than derived twice. Hub pages
    # ride in the same file under their own names.
    with open(os.path.join(DOCS, LASTMOD), "w", encoding="utf-8") as handle:
        json.dump(lastmod, handle, separators=(",", ":"))
    with open(os.path.join(DOCS, PAGE_STATE), "w", encoding="utf-8") as handle:
        json.dump({"version": 1, "pages": states}, handle, separators=(",", ":"))
    with open(CHANGED, "w", encoding="utf-8") as handle:
        handle.writelines(f"{name}\n" for name in changed_pages(data["changed"], states, previous))

    with open(os.path.join(DOCS, "404.html"), "w", encoding="utf-8") as handle:
        handle.write(not_found())

    with open(os.path.join(DOCS, "index.html"), "w", encoding="utf-8") as handle:
        handle.write(homepage(cves, data["kev"], load("trending_poc.json")))

    print(f"Wrote {written:,} CVE pages and {len(hubs['pages']):,} hub pages into {DOCS}; "
          f"{len(data['related']):,} name CVEs with the same author, {len(data['same_product']):,} with the same product")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
