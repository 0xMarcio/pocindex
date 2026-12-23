#!/usr/bin/env python3
"""Write docs/search/, the index the search box reads a few kilobytes at a time.

Each CVE is known by its rank, so that of two equally good matches the first
number wins. For every word, and for every two words in a row, the index lists
the CVEs that have it and where. Beside that lie the finished result rows.

All of it shares one address space, cut into files of which the browser asks for
byte ranges. index.json says where everything begins. docs/logic.js reads it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import zlib
from bisect import bisect_left
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import date
from functools import lru_cache

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import build_pages as pages

OUT = os.path.join(pages.DOCS, "search")
# No piece crosses from one file into the next.
FILE = 1 << 22
# What a block of words may weigh before it is packed, and how many blocks a search may need for one beginning.
BLOCK, SPAN = 40_000, 3
ROWS = 8
OPEN = 5
CURATED = [key for key, _ in pages.SOURCES]

WORD = re.compile(r"[a-z0-9]+")
JOINED = re.compile(r"[a-z0-9]+(?:[-_.]+[a-z0-9]+)+")
# Short names that are nothing without their signs: c++, c#, .net
SIGNED = re.compile(r"[a-z0-9]+(?:\+\+|#)|(?<![a-z0-9])\.[a-z][a-z0-9]*")

# Where a word stands. LEAD and EARLY are the first 80 and 300 characters of the
# description. SEVERAL: the CVE has several links, and which of them have it follows.
LINK, LATE, EARLY, LEAD, NAME, TITLE, ID, SEVERAL = (1 << bit for bit in range(8))
TEXT = LATE | EARLY | LEAD

# Slang against the prose of the records: each also finds what it stands for.
ALIASES = {
    "sqli": ["sql injection"],
    "xss": ["cross site scripting"],
    "rce": ["remote code execution"],
    "lpe": ["privilege escalation"],
    "privesc": ["privilege escalation"],
    "eop": ["elevation of privilege", "privilege escalation"],
    "lfi": ["local file inclusion"],
    "rfi": ["remote file inclusion"],
    "xxe": ["xml external entity"],
    "csrf": ["cross site request forgery"],
    "ssrf": ["server side request forgery"],
    "ssti": ["server side template injection"],
    "idor": ["insecure direct object reference"],
    "dos": ["denial of service"],
    "cmdi": ["command injection"],
    "traversal": ["path traversal", "directory traversal"],
    "deserialization": ["deserialization of untrusted data", "insecure deserialization"],
    "bypass": ["authentication bypass", "authorization bypass"],
    "overflow": ["buffer overflow", "heap overflow", "stack overflow", "integer overflow"],
}
# Phrases of three words and more get an entry of their own: two neighbouring
# pairs do not prove that they stand together.
PHRASES = sorted({phrase for each in ALIASES.values() for phrase in each if phrase.count(" ") > 1})

# The name a vulnerability is known by, when a search is exactly that name.
NAMED = {
    "log4shell": "CVE-2021-44228", "heartbleed": "CVE-2014-0160", "eternalblue": "CVE-2017-0144",
    "eternalromance": "CVE-2017-0145", "wannacry": "CVE-2017-0144", "printnightmare": "CVE-2021-34527",
    "zerologon": "CVE-2020-1472", "spring4shell": "CVE-2022-22965", "proxyshell": "CVE-2021-34473",
    "proxylogon": "CVE-2021-26855", "proxynotshell": "CVE-2022-41040", "citrixbleed": "CVE-2023-4966",
    "citrixbleed2": "CVE-2025-5777", "regresshion": "CVE-2024-6387", "bluekeep": "CVE-2019-0708",
    "shellshock": "CVE-2014-6271", "dirtypipe": "CVE-2022-0847", "dirtycow": "CVE-2016-5195",
    "follina": "CVE-2022-30190", "ghostcat": "CVE-2020-1938", "looneytunables": "CVE-2023-4911",
    "text4shell": "CVE-2022-42889", "pwnkit": "CVE-2021-4034", "baronsamedit": "CVE-2021-3156",
    "moveit": "CVE-2023-34362", "smbghost": "CVE-2020-0796", "petitpotam": "CVE-2021-36942",
    "hivenightmare": "CVE-2021-36934", "serioussam": "CVE-2021-36934", "sambacry": "CVE-2017-7494",
    "drupalgeddon": "CVE-2014-3704", "drupalgeddon2": "CVE-2018-7600", "curveball": "CVE-2020-0601",
    "sigred": "CVE-2020-1350", "poodle": "CVE-2014-3566", "meltdown": "CVE-2017-5754", "spectre": "CVE-2017-5753",
    "krack": "CVE-2017-13077", "zenbleed": "CVE-2023-20593", "downfall": "CVE-2022-40982",
    "terrapin": "CVE-2023-48795", "xzbackdoor": "CVE-2024-3094",
}


# ---- the pieces ----

def varint(number: int) -> bytes:
    out = bytearray()
    while number > 127:
        out.append(number & 127 | 128)
        number >>= 7
    return bytes([*out, number])


VARINTS = [varint(number) for number in range(1 << 14)]


def varints(numbers) -> bytes:
    return b"".join(VARINTS[number] if number < 1 << 14 else varint(number) for number in numbers)


def packed(data: bytes) -> bytes:
    squeeze = zlib.compressobj(9, zlib.DEFLATED, -15)
    return squeeze.compress(data) + squeeze.flush()


class Store:
    """The address space, in memory until it is written as files."""

    def __init__(self) -> None:
        self.data = bytearray()

    def add(self, piece: bytes) -> list[int]:
        if len(piece) > FILE:
            raise ValueError("A piece of the search index is larger than a file")
        room = FILE - len(self.data) % FILE
        if len(piece) > room:
            self.data += bytes(room)
        self.data += piece
        return [len(self.data) - len(piece), len(piece)]

    def section(self, pieces) -> list:
        """Pieces behind each other: where the first one lies, and the size of each."""
        where = [self.add(piece) for piece in pieces]
        return [where[0][0] if where else 0, [size for _, size in where]]

    def write(self, version: str) -> None:
        folder = os.path.join(OUT, version)
        os.makedirs(folder)
        for number, at in enumerate(range(0, len(self.data), FILE)):
            with open(os.path.join(folder, f"{number}.bin"), "wb") as handle:
                handle.write(self.data[at:at + FILE])


# ---- the CVEs in order ----

@lru_cache(maxsize=1)
def corpus() -> list[tuple[dict, list[str], frozenset]]:
    """Every CVE with its links and those the index collects itself, the one to
    show first in front: known exploited, more exploits, likelier exploited, newer."""
    kev, epss = pages.load("kev.json"), pages.load("epss.json")
    ranked = []
    for entry in pages.load("CVE_list.json"):
        links = [url for listed in pages.listed_links(entry).values() for url in listed]
        steps = sum(len(links) >= least for least in (2, 5, 20, 100))
        likely = int((epss.get(entry["cve"]) or [0])[0] * 100 + .5)
        year, number = map(int, entry["cve"].split("-")[1:])
        curated = frozenset(url for key in CURATED for url in entry.get(key) or [])
        ranked.append(((entry["cve"] not in kev, -steps, -likely, -year, -number), entry, links, curated))
    ranked.sort(key=lambda each: each[0])
    return [each[1:] for each in ranked]


# ---- words ----

def joined(run: str) -> list[str]:
    """A name read without its dots and dashes, from each of its parts on: the
    log-4j of an address is found as log4j. The mark keeps it from short terms."""
    parts = WORD.findall(run)
    return ["".join(parts[at:]) + "~" for at in range(len(parts) - 1)]


def words_of(text: str) -> set[str]:
    found = set(WORD.findall(text))
    for run in JOINED.findall(text):
        found.update(joined(run))
    found.update(SIGNED.findall(text))
    return found


def fields(entry: dict) -> tuple[str, str]:
    """What a CVE is about, and its description, as they are searched."""
    title = " ".join([entry.get("title") or "", *(entry.get("vendor") or []), *(entry.get("product") or [])])
    text = entry.get("desc") or ""
    for prefix in ("HackTheBox - ", "VulnHub - ", "UHC - "):
        text = text.replace(prefix, "", 1)
    return title.lower(), text.lower()


def names_in(url: str, curated: bool) -> list[str]:
    """What names an exploit: its repository and its file. The repository of a
    collection describes the collection, so there the file alone."""
    match = re.match(r"https?://(?:www\.)?github\.com/[^/#?]+/([^/#?]+)([^?#]*)", url, re.I)
    if not match or not pages.repo_of(url):
        return []
    inside = re.match(r"/(?:blob|tree)/[^/]+/(.+)", match[2], re.I)
    file = inside[1].rstrip("/").rsplit("/", 1)[-1] if inside else ""
    return [name.lower() for name in (() if curated else (re.sub(r"\.git$", "", match[1], flags=re.I),)) + (file,) if name]


def spot(at: int) -> int:
    return LEAD if at < 80 else EARLY if at < 300 else LATE


def word_index() -> tuple[dict, dict]:
    """For each word its CVEs, as number * 256 + where it stands, and for CVEs
    with several links the links that have it, or their number if all do."""
    words, several = defaultdict(list), {}
    for number, (entry, links, curated) in enumerate(corpus()):
        title, text = fields(entry)
        _, year, digits = entry["cve"].split("-")
        found = dict.fromkeys(("cve", year, digits, f"cve{year}{digits}~", f"{year}{digits}~"), ID)

        def stands(at: int, some) -> None:
            for word in some:
                found[word] = found.get(word, 0) | at

        stands(TITLE, words_of(title))
        stands(LATE, words_of(text))
        opening = text[:400]

        def opens(at: int, end: int, word: str) -> None:
            if at < 300 and end < 400:
                stands(spot(at), [word])

        for match in (*WORD.finditer(opening), *SIGNED.finditer(opening)):
            opens(match.start(), match.end(), match[0])
        for match in JOINED.finditer(opening):
            # A name read from its second part on stands where that part does.
            for part, name in zip(WORD.finditer(match[0]), joined(match[0])):
                opens(match.start() + part.start(), match.end(), name)
        where = defaultdict(list)
        for place, url in enumerate(links):
            target = pages.link_target(url)
            for word in words_of(target.lower()):
                where[word].append(place)
            for name in names_in(target, url in curated):
                stands(NAME, words_of(name))
        stands(LINK | (SEVERAL if len(links) > 1 else 0), where)
        if len(links) > 1:
            for word, places in where.items():
                several[word, number] = places if len(places) < len(links) else len(links)
        for word, marks in found.items():
            words[word].append(number << 8 | marks)
    return words, several


def merge_beginnings(words: dict, several: dict) -> list[str]:
    """One list for each beginning that spans too many blocks, as "re" on the way to "remote"."""
    keys = sorted(words)
    total = [0.0]
    for key in keys:
        total.append(total[-1] + weight(key, words))
    made = []
    for length in range(1, 16):
        at = 0
        while at < len(keys):
            start = keys[at][:length]
            end = bisect_left(keys, start + "\x7f", at) if len(start) == length else at + 1
            if len(start) == length and total[end] - total[at] > BLOCK * SPAN:
                marks, places = defaultdict(int), {}
                for key in keys[at:end]:
                    if length < 4 and key[-1] == "~":
                        continue
                    for row in words[key]:
                        number = row >> 8
                        marks[number] |= row & 255
                        if row & SEVERAL:
                            here, before = several[key, number], places.get(number, [])
                            places[number] = next((each for each in (here, before) if isinstance(each, int)), None) or sorted({*here, *before})
                words[start + "*"] = [number << 8 | marks[number] for number in sorted(marks)]
                several.update(((start + "*", number), each) for number, each in places.items())
                made.append(start)
            at = end
    return made


# ---- words in a row ----

def pair_index() -> tuple[dict, dict]:
    """The same for every two words in a row, and where in the record the first
    of them stands: its place among all words * 4 + the field."""
    pairs, places = defaultdict(list), {}
    for number, (entry, links, curated) in enumerate(corpus()):
        title, text = fields(entry)
        found: dict[str, int] = {}
        standing = defaultdict(list)
        place = 0

        def run(kind: int, mark: int, part: str) -> None:
            nonlocal place
            words, at = WORD.findall(part), 0
            for left, right in zip(words, words[1:]):
                pair = f"{left} {right}"
                found[pair] = found.get(pair, 0) | (mark or spot(at))
                standing[pair].append(place * 4 + kind)
                at += len(left) + 1
                place += 1
            place += 2
            spaced = " ".join(words)
            for phrase in PHRASES:
                if phrase in spaced and (match := re.search(rf"\b{phrase}", spaced)):
                    found[phrase] = found.get(phrase, 0) | (mark or spot(match.start()))
                    standing[phrase].append(0)

        run(0, 0, text)
        run(1, TITLE, title)
        for url in links:
            target = pages.link_target(url)
            for name in names_in(target, url in curated):
                run(2, NAME, name)
            run(3, LINK, target.lower())
        for pair, marks in found.items():
            pairs[pair].append(number << 8 | marks)
            places[pair, number] = standing[pair]
    return pairs, places


# ---- writing lists ----

def weight(key: str, index: dict) -> float:
    return len(key) / 2 + 3 + 2.2 * len(index[key])


def blocks(index: dict) -> list[list[str]]:
    made, size = [[]], 0.0
    for key in sorted(index):
        if made[-1] and size + weight(key, index) > BLOCK:
            made.append([])
            size = 0.0
        made[-1].append(key)
        size += weight(key, index)
    return made


def lists(block: list[str], index: dict, several: dict | None = None) -> bytes:
    """A block: its keys, how many CVEs each has, their numbers as gaps, where
    the word stands in each, and which links of several have it."""
    gaps, marks, links = [], bytearray(), []
    for key in block:
        last = -1
        for row in index[key]:
            number = row >> 8
            gaps.append(number - last - 1)
            marks.append(row & 255)
            last = number
            if row & SEVERAL:
                which = several[key, number]
                links.extend([which * 2] if isinstance(which, int) else [len(which) * 2 + 1, *which])
    text = "\n".join(block).encode()
    return packed(varint(len(text)) + text + varints(len(index[key]) for key in block) + varints(gaps) + bytes(marks) + varints(links))


def standing(block: list[str], pairs: dict, places: dict) -> bytes:
    """Beside a block of pairs: where each of them stands in each CVE, as gaps."""
    out = []
    for key in block:
        for row in pairs[key]:
            last, here = 0, sorted(places[key, row >> 8])
            out.append(len(here))
            for place in here:
                out.append(place - last)
                last = place
    return packed(varints(out))


def word_pieces() -> dict:
    words, several = word_index()
    typos = typo_words(words)
    long = merge_beginnings(words, several)
    parts = blocks(words)
    return {"first": [part[0] for part in parts], "pieces": [lists(part, words, several) for part in parts], "long": long, "typos": typos}


def pair_pieces() -> dict:
    pairs, places = pair_index()
    parts = blocks(pairs)
    return {"first": [part[0] for part in parts], "pieces": [lists(part, pairs) for part in parts],
            "standing": [standing(part, pairs, places) for part in parts]}


def typo_words(words: dict) -> dict[str, bytes]:
    """The words that a misspelled one may stand for, by first letter, the most used first."""
    letters = defaultdict(list)
    for word, rows in words.items():
        if (len(word) > 3 and WORD.fullmatch(word) and not word.isdigit()
                and (len(rows) > 1 or rows[0] & (TEXT | TITLE | NAME))):
            letters[word[0]].append((-len(rows), word))
    return {letter: packed("\n".join(word for _, word in sorted(each)).encode()) for letter, each in letters.items()}


# ---- what a filter and an order need ----

def columns() -> dict[str, bytes]:
    """One value for each CVE: its severity, the sources it has links from, how many links, and its day since 1999."""
    data = facts()
    severity, sources, count, day = bytearray(), bytearray(), [], []
    for entry, links, _ in corpus():
        _, word = pages.rating((data["meta"].get(entry["cve"]) or {}).get("cvss"), data["nuclei"].get(entry["cve"]))
        severity.append(SEVERITIES.index(word) if word in SEVERITIES else 0)
        listed = pages.listed_links(entry)
        groups = {key for key in CURATED if listed[key]} | {pages.poc_source(url) for url in listed["poc"]}
        sources.append(sum(1 << place for place, group in enumerate(SOURCES) if group in groups))
        count.append(len(links))
        known = entry.get("published") or entry.get("poc_observed")
        day.append(max(0, (date.fromisoformat(known) - date(1999, 1, 1)).days) if known else 0)
    halves = lambda numbers: packed(bytes(each & 255 for each in numbers) + bytes(each >> 8 for each in numbers))
    return {"severity": packed(bytes(severity)), "source": packed(bytes(sources)), "count": halves(count), "day": halves(day)}


SEVERITIES = ("", "LOW", "MEDIUM", "HIGH", "CRITICAL")
# As the filters of the homepage name them, in the order of their bits.
SOURCES = (*CURATED, "GitHub", "GHSA", "Other sites")


# ---- the finished rows ----

@lru_cache(maxsize=1)
def facts() -> dict:
    return {"meta": pages.load("cve_metadata.json"), "archives": pages.load_optional("archives.json"),
            **{name: pages.load(f"{name}.json") for name in ("epss", "kev", "nuclei", "repo_meta")}}


# Files of these repositories go by their name, with the source beside it.
FILES = {"zan8in/afrog": "afrog", "chaitin/xray": "xray", "helloexp/0day": "0day", "tzwlhack/vulnerability": "tzwlhack",
         "projectdiscovery/nuclei-templates": "Nuclei"}
# Collections of research on many CVEs.
COLLECTIONS = {"google/security-research": "Google", "github/securitylab": "GitHub Security Lab", "tenable/poc": "Tenable", "pedrib/poc": "pedrib"}


def file_of(url: str) -> str:
    """The last part of a link's path."""
    return pages.decoded(re.split(r"[?#]", pages.link_path(url))[0].rstrip("/").rsplit("/", 1)[-1])


def name_of(url: str, curated: bool, twin: bool) -> tuple[str, str, str]:
    """How a result names an exploit. A name that does not tell its source comes
    with a tag, and the tag with what it is short for."""
    repository = pages.repo_of(url) or ""
    parts = [part for part in pages.urlsplit(url).path.split("/") if part]
    inside = parts[2:3] in (["blob"], ["tree"])
    if re.match(r"https?://(?:www\.)?github\.com/advisories/GHSA-", url, re.I):
        return file_of(url), "GHSA", "GitHub Advisory Database"
    if re.match(r"https?://(?:(?:www\.)?github\.com/rapid7/metasploit-framework/blob|raw\.githubusercontent\.com/rapid7/metasploit-framework)/[^?#]+/modules/", url, re.I):
        return re.sub(r"(?:\.rb)?/?\Z", "", url.rsplit("/modules/", 1)[-1]), "Metasploit", "rapid7/metasploit-framework"
    if re.match(r"https?://(?:www\.)?exploit-db\.com/exploits/\d", url, re.I):
        return f"EDB-{file_of(url)}", "Exploit-DB", "exploit-db.com"
    path = pages.artifact_label(url, folder=True) if repository else ""
    place = re.sub(r"\.git\Z", "", "/".join(parts[:2]), flags=re.I)
    if inside and repository in FILES:
        return path if twin else file_of(url), FILES[repository], place
    if inside and repository == "vulhub/vulhub":
        return path, "Vulhub", place
    if curated and path:
        return path, COLLECTIONS.get(repository, parts[0]), place
    # A linked file is the exploit, not just its repository. An issue, a gist or an advisory goes by its address.
    if repository and (inside or not path):
        return f"{place}/{path}" if path else place, "", ""
    return pages.bare_link(url), "", ""


def short_age(day: str, today: date) -> str:
    try:
        days = (today - date.fromisoformat(day[:10])).days
    except ValueError:
        return ""
    for limit, length, unit in ((14, 1, "d"), (60, 7, "w"), (730, 30, "mo"), (float("inf"), 365, "y")):
        if days < limit:
            return "today" if days < 1 else f"{int(days / length + .5)}{unit}"


def link_row(url: str, cve: str, curated: bool, twin: bool, listed: frozenset, today: date) -> str:
    """One exploit of a result. A snapshot in place of a lost original goes by the original's name and stars."""
    data, esc = facts(), pages.esc
    capture, target = pages.wayback_capture(url), pages.link_target(url)
    name, tag, hint = name_of(target, curated, twin)
    # Where space is short a tagged file goes without its folder, unless that is
    # the product, as in Vulhub, or tells two files apart.
    folder = name.rfind("/") + 1 if tag and tag != "Vulhub" and not twin else 0
    label = (f'<span class="poc-folder">{esc(name[:folder])}</span>' if folder else "") + esc(name[folder:])
    meta = data["repo_meta"].get(pages.repo_of(target) or "")
    return (
        f'<div class="poc-row"><span class="poc-name"><a href="{esc(url)}"{pages.archived_name(name, capture)} target="_blank" '
        f'rel="{"noopener" if curated else "nofollow noopener"}">{label}</a>'
        + (f'<span class="poc-tag" title="{esc(hint)}">{esc(tag)}</span>' if tag else "")
        + f'</span><div class="poc-archive">{pages.archive_link(url, name, data["archives"], cve)}'
        f'{pages.source_files(url, name, data["archives"], listed, cve=cve)}</div>'
        + (f'<span class="poc-stars">{pages.star_cell(meta[0])}</span><span class="poc-age" title="Last push {esc(meta[1])}">'
           f"{short_age(meta[1], today)}</span>" if meta else "")
        + "</div>")


def link_rows(number: int, today: date) -> list[str]:
    """A CVE's exploits by the stars of their repositories, whatever they are called."""
    entry, links, curated = corpus()[number]
    stars = facts()["repo_meta"]

    def rank(url: str) -> tuple:
        target = pages.link_target(url)
        return -(stars.get(pages.repo_of(target) or "") or [-1])[0], target.lower()

    def file(url: str) -> tuple:
        target = pages.link_target(url)
        return *pages.page_key(target).split("/")[1:3], file_of(target)

    files = Counter(map(file, links))
    listed = frozenset(map(pages.link_identity, links))
    return [link_row(url, entry["cve"], url in curated, files[file(url)] > 1, listed, today) for url in sorted(links, key=rank)]


def result(number: int, rest: list[int] | None, today: date) -> str:
    """A CVE as a search shows it. rest is the address of the exploits past the first."""
    entry, links, _ = corpus()[number]
    data, esc, cve = facts(), pages.esc, entry["cve"]
    meta = data["meta"].get(cve) or {}
    score, word = pages.rating(meta.get("cvss"), data["nuclei"].get(cve))
    flagged, likely = data["kev"].get(cve), data["epss"].get(cve)
    title, text = pages.prose(entry.get("title")), pages.prose(entry.get("desc"))
    named = set().union(*map(pages.stands_for, links))
    references = len({pages.page_key(row[0]) for row in meta.get("advisories") or []} - named)
    rows = link_rows(number, today)
    head, body, tail = [f'<h2 class="result-id"><a href="/{cve}">{cve}</a></h2>'], [], []
    if word:
        vector = (pages.canonical_cvss(meta.get("cvss")) or [""] * 4)[3]
        hint = f' title="{esc(vector)}"' if vector else ""
        head.append(f'<span class="score{" is-high" if score is not None and score >= 9 else ""}"{hint}>'
                    f'{f"{pages.tenths(score)} " if score is not None else ""}{word.capitalize()}</span>')
    if flagged:
        head.append(f'<span class="kev" title="Added to CISA KEV {esc(flagged[0])}">Exploited{", ransomware" if flagged[1] else ""}</span>')
    if title:
        body.append(f'<p class="result-title">{esc(title)}</p>')
    # Some records repeat their title as the description.
    if text and text.removesuffix(".") != title.removesuffix("."):
        body.append(f'<p class="result-desc">{esc(text)}</p><button type="button" class="more" data-full hidden>Full description</button>')
    if entry.get("published") or entry.get("poc_observed"):
        tail.append(f'<span>{"Published" if entry.get("published") else "PoC observed"} {esc(entry.get("published") or entry["poc_observed"])}</span>')
    if likely:
        # Rounding must not turn a likelihood into a certainty.
        chance = min(99, int(likely[0] * 100 + .5)) if likely[0] >= .1 else pages.tenths(likely[0] * 100)
        tail.append(f'<span title="{pages.ordinal(min(99, int(likely[1] * 100 + .5)))} percentile">EPSS {chance}%</span>')
    tail.append(f'<a href="https://nvd.nist.gov/vuln/detail/{cve}" target="_blank" rel="noopener">NVD</a>'
                f'<a href="https://www.cve.org/CVERecord?id={cve}" target="_blank" rel="noopener">CVE.org</a>')
    if references:
        tail.append(f'<button type="button" data-references>{references:,} reference{"" if references == 1 else "s"}</button>')
    more = f'<button type="button" class="more" data-rest="{rest[0]}-{rest[1]}">Show all {len(rows):,}</button>' if rest else ""
    return (f'<article class="result-row"><div><div class="result-head">{"".join(head)}</div>{"".join(body)}<div class="result-meta">{"".join(tail)}</div></div>'
            f'<div>{"".join(rows[:OPEN])}{more}</div></article>')


def rest_piece(number: int, today: date) -> bytes:
    return packed("".join(link_rows(number, today)[OPEN:]).encode())


def row_piece(first: int, rests: dict, today: date) -> bytes:
    return packed("".join(result(number, rests.get(number), today) for number in range(first, min(first + ROWS, len(corpus())))).encode())


# ---- all of it ----

def main() -> int:
    built = pages.load("trending_poc.json")["generated"]
    today = date.fromisoformat(built[:10])
    entries, kev, store = corpus(), pages.load("kev.json"), Store()
    number = {entry["cve"]: at for at, (entry, _, _) in enumerate(entries)}
    with ProcessPoolExecutor() as pool:
        words, pairs = pool.submit(word_pieces), pool.submit(pair_pieces)
        many = [at for at, (_, links, _) in enumerate(entries) if len(links) > OPEN]
        rests = dict(zip(many, map(store.add, pool.map(rest_piece, many, [today] * len(many), chunksize=64))))
        starts = range(0, len(entries), ROWS)
        near = [{at: rests[at] for at in range(first, first + ROWS) if at in rests} for first in starts]
        rows = store.section(pool.map(row_piece, starts, near, [today] * len(starts), chunksize=128))
        words, pairs = words.result(), pairs.result()
    directory = {
        "built": built, "file": FILE, "each": ROWS, "count": len(entries), "exploited": sum(entry["cve"] in kev for entry, _, _ in entries),
        "rows": rows, "words": store.section(words["pieces"]), "pairs": store.section(pairs["pieces"]), "standing": store.section(pairs["standing"]),
        "first": {"words": words["first"], "pairs": pairs["first"]}, "long": words["long"], "phrases": PHRASES,
        "columns": {name: store.add(piece) for name, piece in columns().items()},
        "typos": {letter: store.add(piece) for letter, piece in sorted(words["typos"].items())},
        "aliases": ALIASES, "named": {name: number[cve] for name, cve in NAMED.items() if cve in number},
    }
    directory["version"] = hashlib.sha256(store.data).hexdigest()[:16]
    shutil.rmtree(OUT, ignore_errors=True)
    store.write(directory["version"])
    with open(os.path.join(OUT, "index.json"), "w", encoding="utf-8") as handle:
        json.dump(directory, handle, separators=(",", ":"))
    print(f"Wrote the search index of {len(entries):,} CVEs into {OUT}: {len(store.data) / 1e6:.1f} MB, "
          f"{len(words['first'])} blocks of words, {len(pairs['first'])} of pairs, {len(starts):,} of rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
