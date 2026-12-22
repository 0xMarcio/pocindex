"""Curated collection paths are named by place, not by their repository's stars.

The CVE page comes from build_pages; the search results come from logic.js, run
in node the way tests/test_search.js runs it, so the two can be compared.
"""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_pages

KERNELCTF = "https://github.com/google/security-research/tree/master/pocs/linux/kernelctf/CVE-2024-26642_"
VARIANTS = [KERNELCTF + target for target in ("cos", "lts", "mitigation")]
# url: (search tag, label, repository named on the CVE page)
COLLECTION_PATHS = {
    "https://github.com/github/securitylab/tree/main/SecurityExploits/freedesktop/poppler-CVE-2025-52885":
        ("GitHub Security Lab", "freedesktop/poppler-CVE-2025-52885", "github/securitylab"),
    "https://github.com/tenable/poc/tree/master/netatalk/cve_2018_1160":
        ("Tenable", "netatalk/cve_2018_1160", "tenable/poc"),
    "https://github.com/pedrib/PoC/blob/master/advisories/Pwn2Own/Tokyo_2020/minesweeper.md":
        ("pedrib", "advisories/Pwn2Own/Tokyo_2020/minesweeper.md", "pedrib/PoC"),
    "https://github.com/zan8in/afrog/blob/main/pocs/afrog-pocs/CVE/2025/CVE-2025-52885.yaml":
        ("afrog", "CVE-2025-52885.yaml", "zan8in/afrog"),
    "https://github.com/tzwlhack/Vulnerability/blob/main/Poppler/Poppler%20CVE-2025-52885.md":
        ("tzwlhack", "Poppler CVE-2025-52885.md", "tzwlhack/Vulnerability"),
    "https://github.com/example/exploits/tree/main/poppler/CVE-2025-52885":
        ("example", "poppler/CVE-2025-52885", "example/exploits"),
}
ROOT_LINK = "https://github.com/owner/dedicated"
TEMPLATE = "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2021/CVE-2021-44228.yaml"
ADVISORY_TEXT = "https://github.com/pedrib/PoC/blob/master/advisories/webnms-5.2-sp1-pwn.txt"
REPO_META = {
    "google/security-research": [4682, "2026-10-01"],
    "github/securitylab": [1632, "2026-06-08"],
    "tenable/poc": [1335, "2024-11-12"],
    "pedrib/poc": [861, "2025-04-16"],
    "example/exploits": [12, "2026-09-30"],
    "projectdiscovery/nuclei-templates": [13023, "2026-09-26"],
    "owner/dedicated": [120, "2026-09-29"],
}
VARIANT_ENTRY = {"cve": "CVE-2024-26642", "desc": "nf_tables", "poc": [ROOT_LINK], "collections": VARIANTS}
SOURCE_ENTRY = {"cve": "CVE-2025-52885", "desc": "poppler", "poc": [], "collections": list(COLLECTION_PATHS)}
ROOT_ENTRY = {"cve": "CVE-2021-44228", "desc": "log4j", "poc": [], "nuclei": [TEMPLATE], "collections": [ROOT_LINK]}
POC_ENTRY = {"cve": "CVE-2016-6602", "desc": "webnms", "poc": [ADVISORY_TEXT]}
# Everything anyone can get listed: url: (group on the CVE page and source filter, label)
CROWD_SOURCED = {
    ROOT_LINK: ("GitHub", "owner/dedicated"),
    ADVISORY_TEXT: ("GitHub", "pedrib/PoC/advisories/webnms-5.2-sp1-pwn.txt"),
    f"https://github.com/owner/pinned/blob/{'a' * 40}/dir/poc%20one.py": ("GitHub", "owner/pinned/dir/poc one.py"),
    "https://github.com/owner/branch/tree/main": ("GitHub", "owner/branch"),
    "https://github.com/owner/project/issues/30#issuecomment-1": ("GitHub", "owner/project/issues/30#issuecomment-1"),
    "https://github.com/Owner/Cloned.git": ("GitHub", "Owner/Cloned"),
    "https://github.com/owner/linked?next=/security/advisories/GHSA-7f33-f4f5-xwgw": ("GitHub", "owner/linked"),
    "https://github.com/GHSA-tools/demo": ("GitHub", "GHSA-tools/demo"),
    "https://github.com/projectdiscovery/nuclei-templates/issues/37": ("GitHub", "projectdiscovery/nuclei-templates/issues/37"),
    "https://github.com/rapid7/metasploit-framework/pull/8980": ("GitHub", "rapid7/metasploit-framework/pull/8980"),
    "https://github.com/owner/latin/blob/main/demo%FF.py": ("GitHub", "owner/latin/demo%FF.py"),
    "https://github.com/user-attachments/files/843734/poc.pdf": ("GitHub", "user-attachments/files/843734/poc.pdf"),
    "https://gist.github.com/owner/0123456789abcdef": ("GitHub", "gist.github.com/owner/0123456789abcdef"),
    "https://raw.githubusercontent.com/owner/raw/main/poc.py": ("GitHub", "raw.githubusercontent.com/owner/raw/main/poc.py"),
    "https://github.com/advisories/GHSA-7f33-f4f5-xwgw": ("GHSA", "GHSA-7f33-f4f5-xwgw"),
    "https://github.com/owner/project/security/advisories/GHSA-7f33-f4f5-xwgw":
        ("GHSA", "owner/project/security/advisories/GHSA-7f33-f4f5-xwgw"),
    "http://www.exploit-db.com/exploits/18564/": ("Other sites", "EDB-18564"),
    "https://notgithub.com/owner/poc": ("Other sites", "notgithub.com/owner/poc"),
    "https://www.example.org/github.com/owner/poc/": ("Other sites", "example.org/github.com/owner/poc"),
}
CROWD_ENTRY = {"cve": "CVE-2026-1234", "desc": "widget", "poc": list(CROWD_SOURCED)}

HARNESS = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const { MessageChannel } = require('node:worker_threads');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const elements = new Map();
const document = {
  addEventListener() {},
  querySelectorAll: () => [],
  querySelector(selector) {
    if (!elements.has(selector)) elements.set(selector, {
      value: '', innerHTML: '', addEventListener() {}, setAttribute() {}, querySelectorAll: () => []
    });
    return elements.get(selector);
  }
};
const context = vm.createContext({
  console: { warn() {} }, document, performance, MessageChannel, URLSearchParams, URL, AbortController,
  location: { pathname: '/', search: '' },
  window: { matchMedia: () => ({ matches: false }) },
  setTimeout() {}, clearTimeout() {},
  fetch: () => new Promise(() => {})
});
vm.runInContext(fs.readFileSync(input.script, 'utf8'), context);
context.input = input;
const markup = vm.runInContext(
  'repoMeta = input.repoMeta; state.pocOpen.add(input.entry.cve); resultRow(input.entry)', context);
const pages = vm.runInContext('input.pages.map(pageKey)', context);
const filters = vm.runInContext(
  'Object.fromEntries(input.entry.poc.map(url => [url, [...entrySources({ poc: [url] })].map(key => Object.fromEntries(FILTER_OPTIONS.source)[key]).join()]))', context);
vm.runInContext('yieldPort.port1.close(); yieldPort.port2.close();', context);
process.stdout.write(JSON.stringify({ markup, filters, pages }));
"""


def page_blocks(entry: dict) -> dict[str, list[tuple[str, str, str, str, str]]]:
    """(href, label, repository, stars, last push) for each row under each source
    a CVE page groups its exploits by."""
    data = {"cves": [entry], "meta": {}, "epss": {}, "kev": {}, "nuclei": {}, "repo_meta": REPO_META,
            "related": {}, "lastmod": {entry["cve"]: "2026-10-07"}}
    return {
        re.sub(r" ?<span>.*", "", heading): [tuple(html.unescape(re.sub(r"<[^>]+>", "", part)) for part in row) for row in re.findall(
            r'<li><span class="poc-name"><a href="([^"]*)"[^>]*>([^<]*)</a>(?:<span class="poc-tag">([^<]*)</span>)?</span>'
            r'<div class="poc-archive">.*?</div>'
            r'(?:<span class="poc-stars">(.*?)</span><span class="poc-age"[^>]*>([^<]*)</span>)?</li>', body)]
        for heading, body in re.findall(r'<section class="group"><h3>(.*?)</h3>(.*?)</section>', build_pages.page(entry, data), re.S)
    }


def measured(repository: str) -> tuple[str, str]:
    """The star and last push cells of a repository, empty when unmeasured."""
    stars, pushed = REPO_META.get(repository.lower(), (None, ""))
    return f"{build_pages.star_label(stars)} ★" if stars else "", pushed


def search(entry: dict, pages: list[str] = []) -> dict:
    """A CVE's search result, the source filter each of its crowd-sourced links
    answers to, and what the browser takes for the page of each address."""
    node = shutil.which("node")
    if node is None:
        raise unittest.SkipTest("node renders the search results")
    payload = {"script": str(ROOT / "docs" / "logic.js"), "entry": entry, "repoMeta": REPO_META, "pages": pages}
    done = subprocess.run([node, "-e", HARNESS], input=json.dumps(payload), capture_output=True,
                          text=True, timeout=60)
    if done.returncode:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout)


def search_rows(entry: dict) -> dict[str, dict]:
    """The tag, label and star and age cells of each search result PoC row, by href."""
    rows = {}
    for row in search(entry)["markup"].split('<div class="poc-row">')[1:]:
        tag = re.search(r'<span class="poc-tag[^"]*"[^>]*>([^<]*)</span>', row)
        href, label = re.search(r'<a href="([^"]*)"[^>]*>(.*?)</a>', row).groups()
        label = re.sub(r"</?span[^>]*>", "", label)
        measured = re.search(r'<span class="poc-stars"[^>]*>(.*?)</span><span class="poc-age"[^>]*>([^<]*)</span></div>', row, re.S)
        stars, age = measured.groups() if measured else ("", "")
        rows[html.unescape(href)] = {"tag": tag[1] if tag else "", "label": html.unescape(label),
                                     "stars": stars, "age": age}
    return rows


# Addresses of one page on a line of their own; every line is another page.
PAGES = (
    ("https://www.exploit-db.com/exploits/20605", "http://www.exploit-db.com/exploits/20605/", "HTTP://Exploit-DB.com/exploits/20605"),
    ("https://www.exploit-db.com/exploits/206059",),
    ("https://www.exploit-db.com:8443/exploits/20605",),
    ("https://github.com/Owner/PoC", "http://www.github.com/owner/poc.git", "https://github.com/owner/poc/", "https://github.com/owner/PoC#readme",
     "https://github.com/owner/poc.git/#readme"),
    ("https://github.com/owner/poc?tab=readme#usage",),
    ("https://github.com/owner/poc/issues/7",),
    ("https://github.com/Owner/PoC/blob/main/PoC.py", "https://raw.githubusercontent.com/owner/poc/main/PoC.py"),
    ("https://github.com/owner/poc/blob/main/poc.py",),
    ("https://github.com/owner/poc/blob/main/PoC.py#L10",),
    ("https://github.com/owner/poc.git-hooks",),
    ("https://github.com/owner",),
    ("https://gist.github.com/Owner/0a1b", "http://gist.github.com/Owner/0a1b/"),
    ("https://gist.github.com/owner/0a1b",),
    ("https://lists.example.org/a@b/1", "https://www.lists.example.org/a%40b/1"),
    ("https://example.org/caf\u00e9?q=https://github.com/Owner/PoC.git",),
    ("https://example.org/caf%C3%A9",),
    ("https://example.org", "http://example.org/"),
)


class ArtifactLabelTests(unittest.TestCase):
    def test_kernelctf_variants_are_named_by_target(self) -> None:
        self.assertEqual([build_pages.artifact_label(url) for url in VARIANTS], [
            "linux/kernelctf/CVE-2024-26642_cos",
            "linux/kernelctf/CVE-2024-26642_lts",
            "linux/kernelctf/CVE-2024-26642_mitigation",
        ])

    def test_each_collection_is_named_by_its_place_in_the_collection(self) -> None:
        for url, (_, label, _) in COLLECTION_PATHS.items():
            with self.subTest(url=url):
                self.assertEqual(build_pages.artifact_label(url), label)

    def test_roots_advisories_and_other_hosts_are_not_artifacts(self) -> None:
        for url in (ROOT_LINK, ROOT_LINK + "/", "https://github.com/google/security-research/tree/master",
                    "https://github.com/google/security-research/security/advisories/GHSA-7f33-f4f5-xwgw",
                    "https://www.exploit-db.com/exploits/50592"):
            with self.subTest(url=url):
                self.assertEqual(build_pages.artifact_label(url), "")


class CvePageTests(unittest.TestCase):
    def test_kernelctf_variants_keep_identity_and_name_their_repository(self) -> None:
        self.assertEqual(page_blocks(VARIANT_ENTRY)["Collections"], [
            (KERNELCTF + target, "linux/kernelctf/CVE-2024-26642_" + target, "google/security-research", "4.7k ★", "2026-10-01")
            for target in ("cos", "lts", "mitigation")
        ])

    def test_every_collection_names_its_repository_and_what_is_known_of_it(self) -> None:
        self.assertEqual(page_blocks(SOURCE_ENTRY)["Collections"],
                         [(url, label, repository, *measured(repository))
                          for url, (_, label, repository) in sorted(COLLECTION_PATHS.items(), key=lambda item:
                              (-REPO_META.get(item[1][2].lower(), [-1])[0], item[0].lower()))])

    def test_nuclei_templates_are_named_by_their_path(self) -> None:
        self.assertEqual(page_blocks(ROOT_ENTRY)["Nuclei"],
                         [(TEMPLATE, "http/cves/2021/CVE-2021-44228.yaml", "", "13.0k ★", "2026-09-26")])

    def test_repository_roots_and_repository_links_keep_stars_and_push_dates(self) -> None:
        root = [(ROOT_LINK, "owner/dedicated", "", "120 ★", "2026-09-29")]
        self.assertEqual(page_blocks(ROOT_ENTRY)["Collections"], root)
        self.assertEqual(page_blocks(VARIANT_ENTRY)["GitHub"], root)
        self.assertEqual(page_blocks(POC_ENTRY)["GitHub"],
                         [(ADVISORY_TEXT, "pedrib/PoC/advisories/webnms-5.2-sp1-pwn.txt", "", "861 ★", "2025-04-16")])


class SearchAgreementTests(unittest.TestCase):
    def test_search_names_each_collection_path_as_the_cve_page_does(self) -> None:
        tags = {**{url: "Google" for url in VARIANTS}, **{url: row[0] for url, row in COLLECTION_PATHS.items()}}
        for entry in (VARIANT_ENTRY, SOURCE_ENTRY):
            rows = search_rows(entry)
            for href, label, *_ in page_blocks(entry)["Collections"]:
                with self.subTest(href=href):
                    self.assertEqual((rows[href]["tag"], rows[href]["label"]), (tags[href], label))
                    meta = REPO_META.get(build_pages.repo_of(href))
                    self.assertEqual(rows[href]["stars"],
                                     f'{build_pages.star_label(meta[0])} <span class="star">★</span>' if meta else "")
                    self.assertEqual(bool(rows[href]["age"]), bool(meta))

    def test_search_keeps_repository_columns_outside_curated_paths(self) -> None:
        for entry, url, label in ((VARIANT_ENTRY, ROOT_LINK, "owner/dedicated"), (ROOT_ENTRY, ROOT_LINK, "owner/dedicated"),
                                  (POC_ENTRY, ADVISORY_TEXT, "pedrib/PoC/advisories/webnms-5.2-sp1-pwn.txt")):
            with self.subTest(cve=entry["cve"]):
                row = search_rows(entry)[url]
                self.assertEqual((row["tag"], row["label"]), ("", label))
                self.assertRegex(row["stars"], r"^\d+ <span class=\"star\">★</span>$")
                self.assertTrue(row["age"])
        template = search_rows(ROOT_ENTRY)[TEMPLATE]
        self.assertEqual((template["tag"], template["label"], template["stars"]),
                         ("Nuclei", "CVE-2021-44228.yaml", '13.0k <span class="star">★</span>'))
        self.assertTrue(template["age"])

    def test_search_names_and_filters_a_crowd_sourced_link_as_the_cve_page_lists_it(self) -> None:
        page = {href: (group, label) for group, rows in page_blocks(CROWD_ENTRY).items() for href, label, *_ in rows}
        self.assertEqual(page, CROWD_SOURCED)
        filters, rows = search(CROWD_ENTRY)["filters"], search_rows(CROWD_ENTRY)
        for url, (group, label) in CROWD_SOURCED.items():
            with self.subTest(url=url):
                self.assertEqual((filters[url], rows[url]["label"]), (group, label))

    def test_both_take_the_same_addresses_for_one_page(self) -> None:
        addresses = [url for page in PAGES for url in page]
        keys = [build_pages.page_key(url) for url in addresses]
        self.assertEqual(search(ROOT_ENTRY, addresses)["pages"], keys)
        self.assertEqual([len({build_pages.page_key(url) for url in page}) for page in PAGES], [1] * len(PAGES))
        self.assertEqual(len(set(keys)), len(PAGES))


if __name__ == "__main__":
    unittest.main()
