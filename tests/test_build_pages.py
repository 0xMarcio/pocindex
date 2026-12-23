from __future__ import annotations

import copy
import html
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_pages
import build_seo
import build_site

# A source file saved at a pinned commit, as archives.json lists it under its page.
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def raw_file(path: str, repository: str = "owner/poc", commit: str = COMMIT) -> str:
    return f"https://raw.githubusercontent.com/{repository}/{commit}/{path}"


def saved_file(original: str, stamp: str = "20261022161013") -> dict:
    return {"original": original, "url": f"https://web.archive.org/web/{stamp}/{original}", "timestamp": stamp}


class ContentDateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.entry = {"cve": "CVE-2024-1234", "desc": "Widget flaw", "modified": "2024-01-01",
                      "poc": ["https://github.com/owner/poc"]}
        self.data = {"today": "2026-10-06", "meta": {}, "nuclei": {}, "kev": {}, "repo_meta": {}}

    def test_new_links_from_every_source_advance_the_page_date(self) -> None:
        original = build_pages.content_state(self.entry, self.data, {})
        self.assertEqual(original[1], "2024-01-01")
        previous = {self.entry["cve"]: original}
        for source in ("poc", "nuclei", "msf", "edb", "vulhub", "collections"):
            with self.subTest(source=source):
                changed = copy.deepcopy(self.entry)
                changed.setdefault(source, []).append("https://example.com/new-exploit")
                result = build_pages.content_state(changed, self.data, previous)
                self.assertNotEqual(result[0], original[0])
                self.assertEqual(result[1], "2026-10-06")
                self.assertEqual(build_pages.content_state(changed, {**self.data, "today": "2026-10-07"},
                                                          {changed["cve"]: result}), result)

    def test_removed_links_and_changed_assessments_advance_the_date(self) -> None:
        original = build_pages.content_state(self.entry, self.data, {})
        previous = {self.entry["cve"]: original}
        removed = {**self.entry, "poc": []}
        self.assertEqual(build_pages.content_state(removed, self.data, previous)[1], self.data["today"])
        for field, value in (("kev", ["2026-10-06", False]), ("meta", {"cvss": [["3.1", 9.8, "CRITICAL"]]})):
            changed = {**self.data, field: {self.entry["cve"]: value}}
            self.assertEqual(build_pages.content_state(self.entry, changed, previous)[1], self.data["today"])

    def test_new_pages_in_an_established_manifest_get_publication_date(self) -> None:
        previous = {"CVE-2024-9999": ["previous fingerprint", "2024-01-01"]}
        self.assertEqual(build_pages.content_state(self.entry, self.data, previous)[1], self.data["today"])

    def test_stars_scores_and_repository_pushes_do_not_advance_date(self) -> None:
        self.entry["poc"].append("https://github.com/vendor/project/security/advisories/GHSA-1234")
        self.data["repo_meta"] = {"owner/poc": [10, "2024-02-01"], "vendor/project": [5000, "2026-10-06"]}
        original = build_pages.content_state(self.entry, self.data, {})
        self.assertEqual(original[1], "2024-01-01")
        previous = {self.entry["cve"]: original}
        self.data["repo_meta"] = {"owner/poc": [100, "2026-10-06"], "vendor/project": [5000, "2026-10-07"]}
        self.data["epss"] = {self.entry["cve"]: [0.9, 0.99]}
        self.assertEqual(build_pages.content_state(self.entry, self.data, previous), original)

    def test_manifests_fingerprinted_with_repository_pushes_keep_their_dates(self) -> None:
        self.data["repo_meta"] = {"owner/poc": [10, "2024-02-01"]}
        payload = {"entry": self.entry, "cvss": None, "advisories": None, "nuclei": None, "kev": None}
        published = {self.entry["cve"]: [build_pages.digest({**payload, "pushed": {"owner/poc": "2024-02-01"}}),
                                         "2024-02-01"]}
        self.assertEqual(build_pages.content_state(self.entry, self.data, published),
                         [build_pages.digest(payload), "2024-02-01"])
        changed = {**self.entry, "desc": "Widget flaw, now remote"}
        self.assertEqual(build_pages.content_state(changed, self.data, published)[1], self.data["today"])

    def test_confirmed_snapshots_advance_the_date_and_other_archive_records_do_not(self) -> None:
        url, stamp = self.entry["poc"][0], "20251021093000"
        record = {"url": f"https://web.archive.org/web/{stamp}/{url}", "timestamp": stamp}
        original = build_pages.content_state(self.entry, self.data, {})
        previous = {self.entry["cve"]: original}
        # Records the page cannot render leave it as published.
        for archives in ({}, {"https://github.com/owner/other": record}, {url: {**record, "timestamp": "20251021093001"}},
                         {url: {**record, "url": f"http://web.archive.org/web/{stamp}/{url}"}}):
            with self.subTest(archives=archives):
                self.assertEqual(build_pages.content_state(self.entry, {**self.data, "archives": archives}, previous),
                                 original)
        archived = build_pages.content_state(self.entry, {**self.data, "archives": {url: record}}, previous)
        self.assertNotEqual(archived[0], original[0])
        self.assertEqual(archived[1], self.data["today"])
        later = {**self.data, "today": "2026-10-07"}
        self.assertEqual(build_pages.content_state(self.entry, {**later, "archives": {url: {**record, "checked": "x"}}},
                                                   {self.entry["cve"]: archived}), archived)
        self.assertEqual(build_pages.content_state(self.entry, later, {self.entry["cve"]: archived})[1], "2026-10-07")

    def test_saved_files_advance_the_date_and_other_file_records_do_not(self) -> None:
        url, cid = self.entry["poc"][0], self.entry["cve"]

        def archived(files: object, data: dict = self.data) -> dict:
            return {**data, "archives": {url: {"files": files}}}

        original = build_pages.content_state(self.entry, self.data, {})
        previous = {cid: original}
        # Files the page cannot show leave it as published.
        for files in ([], [saved_file(raw_file("poc.py", "owner/other"))], [saved_file(raw_file("poc.py", commit="main"))],
                      [{**saved_file(raw_file("poc.py")), "timestamp": "20261022161014"}],
                      [saved_file("https://hackerone.com/reports/123456.json")]):
            with self.subTest(files=files):
                self.assertEqual(build_pages.content_state(self.entry, archived(files), previous), original)
        # A first saved file advances the page while its own snapshot is pending.
        first = build_pages.content_state(self.entry, archived([saved_file(raw_file("poc.py"))]), previous)
        self.assertNotEqual(first[0], original[0])
        self.assertEqual(first[1], self.data["today"])
        later = {**self.data, "today": "2026-10-07"}
        # Order, repeats and older captures of the same file change nothing the page shows.
        same = [saved_file(raw_file("poc.py"), "20261021120000"), saved_file(raw_file("poc.py")), saved_file(raw_file("poc.py"))]
        self.assertEqual(build_pages.content_state(self.entry, archived(same, later), {cid: first}), first)
        # A refreshed capture, or another file, does.
        for files in ([saved_file(raw_file("poc.py"), "20261023100000")],
                      [saved_file(raw_file("poc.py")), saved_file(raw_file("lib.py"))]):
            with self.subTest(files=files):
                changed = build_pages.content_state(self.entry, archived(files, later), {cid: first})
                self.assertNotEqual(changed[0], first[0])
                self.assertEqual(changed[1], "2026-10-07")
        # A file the page lists in a row of its own is not disclosed, or counted, twice.
        listed = {**self.entry, "poc": [url, raw_file("poc.py")]}
        self.assertEqual(build_pages.content_state(listed, archived([saved_file(raw_file("poc.py"))]), {}),
                         build_pages.content_state(listed, self.data, {}))
        # Pages with a snapshot and no files keep the fingerprint they were published with.
        snapshot = {"url": f"https://web.archive.org/web/20251021093000/{url}", "timestamp": "20251021093000"}
        payload = {"entry": self.entry, "cvss": None, "advisories": None, "nuclei": None, "kev": None,
                   "archives": {url: [snapshot["url"], snapshot["timestamp"]]}}
        self.assertEqual(build_pages.content_state(self.entry, {**self.data, "archives": {url: snapshot}}, {})[0],
                         build_pages.digest(payload))

    def test_missing_manifest_bootstraps_but_outages_do_not_erase_state(self) -> None:
        with patch.object(build_pages.request, "urlopen", side_effect=HTTPError("url", 404, "missing", {}, None)):
            self.assertEqual(build_pages.previous_page_state(), {})
        with patch.object(build_pages.request, "urlopen", side_effect=URLError("offline")):
            with self.assertRaises(URLError):
                build_pages.previous_page_state()
        with patch.object(build_pages.request, "urlopen", return_value=io.BytesIO(b'{"version":1,"pages":{}}')):
            self.assertEqual(build_pages.previous_page_state(), {})


class SeoOutputTests(unittest.TestCase):
    def test_removing_the_newest_cve_advances_hub_and_sitemap_dates(self) -> None:
        from xml.etree import ElementTree
        entries = [{"cve": f"CVE-2024-{n}", "poc": ["https://github.com/owner/poc"]} for n in (1001, 1002)]
        data = {"kev": {}, "lastmod": {entries[0]["cve"]: "2024-01-01", entries[1]["cve"]: "2026-10-06"},
                "today": "2026-10-06"}
        first = build_pages.hub_pages(entries, data)
        remaining = entries[:1]
        updated = build_pages.hub_pages(remaining, {**data, "previous": first["states"], "today": "2026-10-07"})
        self.assertEqual(updated["lastmod"]["2024"], "2026-10-07")
        self.assertEqual(updated["lastmod"]["CVE-2024-1xxx"], "2026-10-07")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "CVE_list.json").write_text(json.dumps(remaining))
            (root / "page_lastmod.json").write_text(json.dumps({entries[0]["cve"]: "2024-01-01", **updated["lastmod"]}))
            with patch.multiple(build_seo, DOCS=directory, ROBOTS=str(root / "robots.txt"), SITEMAP=str(root / "sitemap.xml")):
                build_seo.main()
            index = ElementTree.parse(root / "sitemap.xml")
            ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            dates = {row.find("s:loc", ns).text: row.find("s:lastmod", ns).text for row in index.findall("s:sitemap", ns)}
            self.assertEqual(dates[f"{build_seo.SITE}/sitemap-2024.xml"], "2026-10-07")

    def test_block_ranges_use_valid_cve_number_padding(self) -> None:
        entry = {"cve": "CVE-2024-0001", "poc": ["https://github.com/owner/poc"]}
        hubs = build_pages.hub_pages([entry], {"kev": {}, "lastmod": {entry["cve"]: "2024-01-01"}, "today": "2026-10-06"})
        self.assertIn("CVE-2024-0000 to CVE-2024-0999", hubs["pages"]["CVE-2024-0xxx.html"])
        self.assertIn('<a href="/CVE-2024-0xxx"><span class="wide">CVE-2024-</span>0xxx</a><span>1</span>', hubs["pages"]["2024.html"])

    def test_opensearch_escapes_description_as_xml(self) -> None:
        from xml.etree import ElementTree
        with patch.object(build_seo, "DESCRIPTION", "PoCs & CVEs <indexed>"):
            descriptor = ElementTree.fromstring(build_seo.opensearch())
        self.assertEqual(descriptor.find("{http://a9.com/-/spec/opensearch/1.1/}Description").text, "PoCs & CVEs <indexed>")


class ParsedPage(HTMLParser):
    def __init__(self, markup: str) -> None:
        super().__init__()
        self.tags = []
        self.text = []
        self.feed(markup)

    def handle_starttag(self, tag, attrs) -> None:
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data) -> None:
        self.text.append(data)


class PageShellTests(unittest.TestCase):
    ENTRIES = [{"cve": cid, "poc": ["https://github.com/owner/poc"]}
               for cid in ("CVE-2024-1001", "CVE-2024-2001", "CVE-2025-1001")]
    DATA = {"meta": {}, "epss": {}, "kev": {}, "nuclei": {}, "repo_meta": {}, "related": {},
            "lastmod": {entry["cve"]: "2025-01-01" for entry in ENTRIES}, "today": "2026-12-22"}

    def test_every_page_has_the_same_foot_and_an_accessible_search(self) -> None:
        def part(tag: str, markup: str) -> str:
            found = re.findall(rf"<{tag}\b[^>]*>(.*?)</{tag}>", markup, re.S)
            self.assertEqual(len(found), 1)
            return found[0]

        for sponsor in ("false", "true"):
            with patch.dict(build_pages.os.environ, {"POCINDEX_SPONSORS_ENABLED": sponsor}):
                home = HomepageTests().render()
                pages = {"cve": build_pages.page(self.ENTRIES[0], self.DATA), "404": build_pages.not_found(),
                         **build_pages.hub_pages(self.ENTRIES, self.DATA)["pages"]}
            links = {attrs.get("href") for tag, attrs in ParsedPage(part("footer", home)).tags if tag == "a"}
            self.assertEqual(links, {"/", "#sources", "https://github.com/0xMarcio/pocindex"} |
                             ({"https://github.com/sponsors/0xMarcio"} if sponsor == "true" else set()))
            nav = re.search(r'<nav aria-label="Site">.*?</nav>', home).group(0)
            # The homepage reaches its own sections without dropping the search in its address.
            self.assertIn('<a href="#years">Years</a>', nav)
            for name, markup in pages.items():
                with self.subTest(page=name, sponsor=sponsor):
                    self.assertEqual(part("footer", markup), part("footer", home).replace('"#sources"', '"/#sources"'))
                    header = part("header", markup)
                    self.assertIn(nav.replace('"#years"', '"/#years"'), header)
                    top = ParsedPage(header)
                    forms = [attrs for tag, attrs in top.tags if tag == "form"]
                    self.assertEqual(len(forms), 1)
                    self.assertEqual({key: forms[0].get(key) for key in ("role", "action", "method")},
                                     {"role": "search", "action": "/", "method": "get"})
                    fields = [attrs for tag, attrs in top.tags if tag == "input"]
                    self.assertEqual(len(fields), 1)
                    self.assertEqual(fields[0]["name"], "q")
                    self.assertEqual(fields[0]["type"], "search")
                    self.assertTrue(fields[0].get("aria-label"))
                    self.assertRegex(header, r'<button type="submit">Search</button>')
                    # Counts change hourly and belong to the homepage.
                    self.assertNotRegex(" ".join(top.text), r"\d")

    def test_every_page_has_the_switch_and_its_choice_before_the_stylesheet(self) -> None:
        pages = {"home": HomepageTests().render(), "cve": build_pages.page(self.ENTRIES[0], self.DATA),
                 "404": build_pages.not_found(), **build_pages.hub_pages(self.ENTRIES, self.DATA)["pages"]}
        self.assertEqual(len(pages), 8)
        for name, markup in pages.items():
            with self.subTest(page=name):
                self.assertEqual(markup.count('<button type="button" class="shade" aria-label="Dark mode"></button></nav>'), 1)
                self.assertLess(markup.index(build_pages.THEME), markup.index('<link rel="stylesheet"'))
                # The switch exists by the time its script can run, and nothing waits for that script.
                self.assertRegex(markup, r'</header>\n<script src="/page\.js\?v=[0-9a-f]{16}" async></script>')

    def test_redesign_kept_year_dates_and_dated_blocks_for_their_scores(self) -> None:
        # Fingerprints published before pages were dated by their data alone. A year
        # lists what it did; a block lists scores it did not.
        previous = {
            "CVE-2024-1xxx": ["a43935c8952264a435cdde68247daa45e6f402b00f407e7237b6ea48a4c99a5f", "2024-01-01"],
            "CVE-2024-2xxx": ["308d398775e7d8c82b0882741118d8957a6d0ee6a6b663f67e035e5211271fec", "2024-01-01"],
            "2024": ["360bcb0b7f2dd20e6282431af8126674ed73ffdfc42fdaeada8b77aa41099eb1", "2024-01-01"],
        }
        entries = [self.ENTRIES[0], {**self.ENTRIES[1], "poc": ["https://github.com/owner/other"]}]
        data = {**self.DATA, "today": "2026-12-23", "previous": previous}
        self.assertEqual(build_pages.hub_pages(entries, data)["lastmod"],
                         {"CVE-2024-1xxx": "2026-12-23", "CVE-2024-2xxx": "2026-12-23", "2024": "2024-01-01"})
        # A year that appears with the same build is a neighbour the old page did not have.
        self.assertEqual(build_pages.hub_pages([*entries, self.ENTRIES[2]], data)["lastmod"]["2024"], "2024-01-01")

    def test_a_hub_page_is_dated_by_what_it_lists(self) -> None:
        first = build_pages.hub_pages(self.ENTRIES, self.DATA)
        later = {**self.DATA, "today": "2027-01-01", "previous": first["states"]}
        with patch.object(build_pages, "header", return_value="<header>New</header>"), \
                patch.object(build_pages, "score_cell", return_value="<i>new markup</i>"):
            self.assertEqual(build_pages.hub_pages(self.ENTRIES, later)["states"], first["states"])
        for field, value in (("meta", {"cvss": [["3.1", 9.8, "CRITICAL"]]}), ("nuclei", {"severity": "critical", "cvss": 9.8}),
                             ("kev", ["2026-12-01", False])):
            with self.subTest(field=field):
                dates = build_pages.hub_pages(self.ENTRIES, {**later, field: {"CVE-2024-2001": value}})["lastmod"]
                self.assertEqual({name for name, day in dates.items() if day == "2027-01-01"}, {"CVE-2024-2xxx"})
        added = build_pages.hub_pages([*self.ENTRIES, {"cve": "CVE-2026-0001", "poc": []}],
                                      {**later, "lastmod": {**self.DATA["lastmod"], "CVE-2026-0001": "2027-01-01"}})["lastmod"]
        self.assertEqual({name for name, day in added.items() if day == "2027-01-01"}, {"2026", "CVE-2026-0xxx"})

    def test_missing_page_names_exactly_the_cves_an_address_can_name(self) -> None:
        pattern = re.search(r"= /(.+)/i\.exec", build_pages.not_found()).group(1).replace("\\/", "/")
        for path, named in (("/CVE-2026-1234", "CVE-2026-1234"), ("/cve-1999-0001/", "cve-1999-0001"),
                            ("/CVE-2100-123456", "CVE-2100-123456"), ("/CVE-1998-1234", None), ("/CVE-2101-1234", None),
                            ("/CVE-2026-123", None), ("/CVE-2026-01234", None), ("/CVE-2026-1234/poc", None),
                            ("/x/CVE-2026-1234", None), ("/CVE-2026-1234<b>", None)):
            with self.subTest(path=path):
                found = re.match(pattern + r"\Z", path, re.I)
                self.assertEqual(found.group(1) if found else None, named)

    def test_missing_page_sends_another_spelling_to_the_cves_own_address(self) -> None:
        node = shutil.which("node")
        if node is None:
            raise unittest.SkipTest("node runs the page's script")
        script = re.search(r"<script>(.*?)</script>", build_pages.not_found().split("<body>")[1], re.S).group(1)
        paths = ["/CVE-2024-26642", "/CVE-2024-26642/", "/cve-2024-26642", "/nothing-here"]
        done = subprocess.run([node, "-e", '''
const { script, paths } = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(paths.map(pathname => {
  const heading = {}, notice = { hidden: true }, seen = { to: null };
  const location = { pathname, replace: address => { seen.to = address; } };
  const document = { querySelector: name => name === 'h1' ? heading : notice, querySelectorAll: () => [] };
  new Function('location', 'document', script)(location, document);
  return [seen.to, heading.textContent ?? null, notice.hidden];
})));'''], input=json.dumps({"script": script, "paths": paths}), capture_output=True, text=True, timeout=60)
        self.assertEqual(done.stderr, "")
        # Only the address a CVE's page would have can say that there is none.
        self.assertEqual(json.loads(done.stdout), [[None, "CVE-2024-26642", False], ["/CVE-2024-26642", None, True],
                                                   ["/CVE-2024-26642", None, True], [None, None, True]])


class SearchResultTests(unittest.TestCase):
    """What a search engine shows of a page: its title, its description and its breadcrumbs."""

    def page(self, entry: dict, **data) -> dict[str, str]:
        entry = {"poc": ["https://github.com/owner/poc"], **entry}
        markup = build_pages.page(entry, {**PageShellTests.DATA, "lastmod": {entry["cve"]: "2026-12-22"}, **data})
        found = {name: html.unescape(value) for name, value in re.findall(r'<meta (?:name|property)="([^"]+)" content="([^"]*)"', markup)}
        return {**found, "title": html.unescape(re.search("<title>(.*?)</title>", markup)[1]), "markup": markup}

    def test_a_title_names_the_flaw_even_when_the_record_has_no_title(self) -> None:
        flaw = "SQL injection vulnerability in functions/global.php in Elemata CMS RC 3.0 allows remote attackers to execute SQL"
        begins = "SQL injection vulnerability in functions/global.php in Elemata CMS RC 3.0 allows remote attackers to execute\u2026"
        for desc, about in ((flaw, begins), (f"** UNSUPPORTED WHEN ASSIGNED **  ** DISPUTED ** {flaw}", begins),
                            ("A flaw.This issue is old", "A flaw. This issue is old")):
            with self.subTest(desc=desc):
                self.assertEqual(self.page({"cve": "CVE-2013-4952", "desc": desc})["title"],
                                 f"CVE-2013-4952: 1 public PoC exploit. {about} | PoC Index")
        self.assertEqual(self.page({"cve": "CVE-2013-4952", "desc": flaw, "title": "Elemata CMS  SQL injection"})["title"],
                         "CVE-2013-4952: 1 public PoC exploit. Elemata CMS SQL injection | PoC Index")
        for desc in ("Public proof-of-concept links are available. Official CVE details are pending.", ""):
            self.assertEqual(self.page({"cve": "CVE-2013-4952", "desc": desc})["title"],
                             "CVE-2013-4952: 1 public PoC exploit | PoC Index")

    def test_a_description_says_where_the_exploits_are_and_leaves_room_for_the_flaw(self) -> None:
        cve, title = "CVE-2021-44228", "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints"
        rated = {"meta": {cve: {"cvss": [["3.1", 10.0, "CRITICAL", "", "NVD", "Primary"]]}}, "kev": {cve: ["2021-12-10", 1]}}
        everywhere = {"cve": cve, "title": title, "desc": "Apache Log4j2 2.0 to 2.15 \u2026", "poc": [
            "https://github.com/owner/poc", "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q", "https://example.com/poc"],
            "msf": ["https://github.com/rapid7/metasploit-framework/blob/master/modules/a.rb"],
            "nuclei": ["https://github.com/projectdiscovery/nuclei-templates/blob/main/a.yaml"],
            "edb": ["https://www.exploit-db.com/exploits/1"], "vulhub": ["https://github.com/vulhub/vulhub/tree/master/a"],
            "collections": ["https://github.com/zan8in/afrog/blob/main/a.yaml"]}
        shown = self.page(everywhere, **rated)["description"]
        self.assertTrue(shown.startswith("8 public PoC exploits from GitHub, Metasploit, Nuclei and more. "
                                         "CVSS 10.0, exploited in the wild. Apache Log4j2 JNDI features do not"), shown)
        self.assertGreaterEqual(len(shown.split("in the wild. ")[1]), 45)
        for entry, data, expected in (
                ({"desc": "A flaw"}, {}, "1 public PoC exploit from GitHub. A flaw"),
                ({"desc": "A flaw", "poc": ["https://example.com/poc"]}, {}, "1 public PoC exploit. A flaw"),
                ({"desc": "A flaw", "poc": ["https://example.com/poc", "https://github.com/owner/poc"]}, {},
                 "2 public PoC exploits from GitHub and other sites. A flaw"),
                ({"desc": "A flaw"}, {"kev": rated["kev"]}, "1 public PoC exploit from GitHub. Exploited in the wild. A flaw")):
            with self.subTest(expected=expected):
                self.assertEqual(self.page({"cve": cve, **entry}, **data)["description"], expected)
        self.assertLessEqual(len(shown), 155)

    def test_every_page_below_the_homepage_names_the_way_to_it(self) -> None:
        pages = {**build_pages.hub_pages(PageShellTests.ENTRIES, PageShellTests.DATA)["pages"],
                 "CVE-2024-1001.html": build_pages.page(PageShellTests.ENTRIES[0], PageShellTests.DATA)}
        for name, trail in (("2024.html", ["CVE-2024"]), ("CVE-2024-1xxx.html", ["CVE-2024", "CVE-2024-1xxx"]),
                            ("CVE-2024-1001.html", ["CVE-2024", "CVE-2024-1xxx", "CVE-2024-1001"])):
            with self.subTest(page=name):
                blocks = map(json.loads, re.findall(r'<script type="application/ld\+json">(.*?)</script>', pages[name]))
                items = next(block for block in blocks if block["@type"] == "BreadcrumbList")["itemListElement"]
                self.assertEqual([item["name"] for item in items], ["PoC Index", *trail])
                self.assertEqual([item["position"] for item in items], list(range(1, len(trail) + 2)))
                self.assertEqual(items[0]["item"], "https://pocindex.io/")
                self.assertEqual(items[1]["item"], "https://pocindex.io/2024")
                self.assertEqual(f'{items[-1]["item"].rpartition("/")[2]}.html', name)


class RelatedTests(unittest.TestCase):
    @staticmethod
    def entries(count: int, **fields) -> list[dict]:
        return [{"cve": f"CVE-2024-{1000 + number}", "poc": [], **fields} for number in range(count)]

    def test_a_ring_links_every_member_equally_often_and_the_next_ones_first(self) -> None:
        for size in (2, 3, 7, 9):
            entries = self.entries(size, vendor=["Palo Alto Networks"], product=["PAN-OS", "Cloud NGFW"])
            found = build_pages.build_same_product(entries, {})
            named = Counter(other for _, others in found.values() for other in others)
            with self.subTest(size=size):
                self.assertEqual({product for product, _ in found.values()}, {"PAN-OS"})
                self.assertEqual(set(named.values()), {min(size - 1, build_pages.RELATED)})
                self.assertEqual(len(named), size)
                self.assertTrue(all(cid not in others for cid, (_, others) in found.items()))
        self.assertEqual(found["CVE-2024-1007"][1],
                         [f"CVE-2024-{number}" for number in (1008, 1000, 1001, 1002, 1003, 1004)])

    def test_a_product_needs_one_vendor_and_somebody_else_in_it(self) -> None:
        def pair(first: dict, second: dict) -> dict:
            return build_pages.build_same_product([{"cve": "CVE-2024-1000", **first}, {"cve": "CVE-2024-1001", **second}], {})

        same = {"vendor": ["Acme"], "product": ["Router"]}
        self.assertEqual(len(pair(same, {"vendor": ["ACME"], "product": ["router", "Switch"]})), 2)
        for other in ({"vendor": ["Other"], "product": ["Router"]}, {"vendor": ["Acme"], "product": ["Switch", "Router"]},
                      {"vendor": ["Acme", "Other"], "product": ["Router"]}, {"product": ["Router"]}, {"vendor": ["Acme"]}):
            with self.subTest(other=other):
                self.assertEqual(pair(same, other), {})
        for nameless in ({"vendor": ["unspecified"], "product": ["Router"]}, {"vendor": ["Acme"], "product": ["security-advisories"]}):
            self.assertEqual(pair(nameless, nameless), {})

    def test_every_page_of_a_product_spells_it_as_most_records_do(self) -> None:
        entries = [{"cve": f"CVE-2024-{1000 + number}", "vendor": ["Zyxel"], "product": [name]}
                   for number, name in enumerate(("USG series Firmware", "USG Series firmware", "USG Series firmware"))]
        self.assertEqual({product for product, _ in build_pages.build_same_product(entries, {}).values()}, {"USG Series firmware"})

    def test_authors_count_once_and_what_they_name_is_not_repeated(self) -> None:
        mine = [f"https://github.com/author/{name}" for name in ("one", "two/blob/main/a.py", "two/blob/main/b.py")]
        entries = [{"cve": f"CVE-2024-{number}", "poc": mine, "vendor": ["Acme"], "product": ["Router"]}
                   for number in (10000, 9999, 1000)]
        related = build_pages.build_related(entries)
        self.assertEqual(related["CVE-2024-9999"], ["CVE-2024-10000", "CVE-2024-1000"])
        self.assertEqual(build_pages.build_same_product(entries, related), {})
        crowd = [{**entry, "poc": ["https://github.com/author/one", "https://github.com/author/two"]} for entry in self.entries(41)]
        self.assertEqual(build_pages.build_related(crowd), {})
        self.assertEqual(len(build_pages.build_related(crowd[:40])), 40)

    def test_a_page_lists_both_under_plain_headings(self) -> None:
        entry = PageShellTests.ENTRIES[0]
        data = {**PageShellTests.DATA, "titles": {"CVE-2024-2001": "Second <flaw>"},
                "same_product": {entry["cve"]: ("A&B", ["CVE-2024-2001"])}, "related": {entry["cve"]: ["CVE-2025-1001"]}}
        body = build_pages.page(entry, data).split('<div class="cve-body">')[1]
        self.assertIn('<h2>More in A&amp;B</h2><ul class="cve-related"><li><a href="/CVE-2024-2001"><b>CVE-2024-2001</b> '
                      'Second &lt;flaw&gt;</a></li></ul><h2>More by these authors</h2><ul class="cve-related"><li>'
                      '<a href="/CVE-2025-1001"><b>CVE-2025-1001</b> </a></li></ul>', body)
        self.assertNotIn("<h2>More", build_pages.page(entry, PageShellTests.DATA))
        long = {**data, "same_product": {entry["cve"]: ("Snapdragon Auto, " * 9, ["CVE-2024-2001"])}}
        self.assertIn("<h2>More in Snapdragon Auto, Snapdragon Auto, Snapdragon Auto\u2026</h2>", build_pages.page(entry, long))


class ChangedPagesTests(unittest.TestCase):
    ENTRIES = [{"cve": cid, "desc": "A flaw", "poc": ["https://github.com/owner/poc"]}
               for cid in ("CVE-2024-1001", "CVE-2024-1002", "CVE-2025-1001")]

    def build(self, entries: list[dict], previous: dict) -> tuple[list[str], dict]:
        data = {**PageShellTests.DATA, "changed": set(), "previous": previous}
        states = {entry["cve"]: build_pages.content_state(entry, data, previous) for entry in entries}
        data["lastmod"] = {cid: state[1] for cid, state in states.items()}
        states.update(build_pages.hub_pages(entries, data)["states"])
        return build_pages.changed_pages(data["changed"], states, previous), states

    def test_only_what_is_new_gone_or_different_is_announced(self) -> None:
        first, states = self.build(self.ENTRIES, {})
        self.assertEqual(first, [])
        self.assertEqual(self.build(self.ENTRIES, states)[0], [])
        different = [{**self.ENTRIES[0], "desc": "Another flaw"}, *self.ENTRIES[1:]]
        self.assertEqual(self.build(different, states)[0], ["CVE-2024-1001", "CVE-2024-1xxx"])
        new = {"cve": "CVE-2025-1002", "desc": "New", "poc": ["https://github.com/owner/new"]}
        self.assertEqual(self.build([different[0], self.ENTRIES[2], new], states)[0],
                         ["CVE-2025-1002", "CVE-2024-1002", "2025", "CVE-2025-1xxx", "2024", "CVE-2024-1001", "CVE-2024-1xxx"])

    def test_a_page_that_kept_its_date_is_not_announced(self) -> None:
        # Fingerprints of an earlier scheme differ, but stand for the same content.
        entry, repo_meta = self.ENTRIES[0], {"owner/poc": [1, "2026-12-01"]}
        data = {**PageShellTests.DATA, "changed": set(), "repo_meta": repo_meta}
        payload = {"entry": entry, "cvss": None, "advisories": None, "nuclei": None, "kev": None}
        previous = {entry["cve"]: [build_pages.digest({**payload, "pushed": {"owner/poc": "2026-12-01"}}), "2026-11-01"]}
        self.assertEqual(build_pages.content_state(entry, data, previous)[1], "2026-11-01")
        self.assertEqual(data["changed"], set())

    def test_the_newest_come_first_when_there_are_too_many(self) -> None:
        states = {f"CVE-2024-{number}": ["", ""] for number in range(1000, 1010)}
        previous = {name: ["", ""] for name in list(states)[:8]}
        with patch.object(build_pages, "CHANGED_LIMIT", 4):
            self.assertEqual(build_pages.changed_pages(set(states), states, previous),
                             ["CVE-2024-1009", "CVE-2024-1008", "CVE-2024-1007", "CVE-2024-1006"])


class HomepageTests(unittest.TestCase):
    def render(self, total: int = 123456) -> str:
        return build_pages.homepage(
            [{"cve": "CVE-2030-1234"}, {"cve": "CVE-2024-3400"}],
            {"CVE-2024-3400": ["2024-04-12", False]},
            {"total_cves": total, "with_pocs": 2, "generated": "2030-01-02T12:00:00Z", "landed": [
                {"cve": "CVE-2030-1234", "stars": 5, "released": "2030-01-02T09:00:00Z", "page": "/CVE-2030-1234",
                 "name": "Example PoC", "url": "https://github.com/owner/poc", "title": "A widget flaw", "cvss": 9.8},
                {"cve": "CVE-2030-9999", "stars": None, "released": "2030-01-01T00:00:00Z", "page": None,
                 "name": "New PoC", "url": "https://github.com/owner/new", "title": "</script><script>alert(1)</script>"},
            ], "items": [
                {"cve": "CVE-2024-3400", "stars": 40, "pushed": "2030-01-01T00:00:00Z", "page": "/CVE-2024-3400",
                 "name": "Trending PoC", "url": "https://github.com/owner/trending", "title": "A trending flaw"},
            ]},
        )

    def test_initial_html_has_current_counts_and_crawlable_links(self) -> None:
        for total in (123456, 123457):
            page = ParsedPage(self.render(total))
            text = " ".join("".join(page.text).split())
            self.assertIn("Search 2 CVEs with public exploits", text)
            self.assertIn("Exploited 1", text)
            self.assertIn("owner/poc", text)
            self.assertIn("A widget flaw", text)
            links = [attrs.get("href") for tag, attrs in page.tags if tag == "a"]
            self.assertIn("/2030", links)
            self.assertIn("/2024", links)
            self.assertNotIn("/2026", links)
            self.assertIn("/CVE-2030-1234", links)
            self.assertNotIn("/CVE-2030-9999", links)
            # Every source the index draws on is credited here, where each page's footer points.
            self.assertTrue({
                "https://github.com/search?q=cve+poc&type=repositories", "https://www.exploit-db.com/",
                "https://github.com/rapid7/metasploit-framework", "https://github.com/projectdiscovery/nuclei-templates",
                "https://github.com/vulhub/vulhub", "https://nvd.nist.gov/", "https://www.cve.org/",
                "https://github.com/advisories", "https://github.com/cisagov/vulnrichment",
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "https://www.first.org/epss/",
            } <= set(links))
            self.assertTrue(any(attrs.get("id") == "sources" for _, attrs in page.tags))

    def test_metadata_is_consistent_and_does_not_bake_in_counts(self) -> None:
        page = ParsedPage(self.render())
        descriptions = [attrs["content"] for tag, attrs in page.tags if tag == "meta" and
                        (attrs.get("name") in {"description", "twitter:description"} or
                         attrs.get("property") == "og:description")]
        self.assertEqual(descriptions, [build_pages.DESCRIPTION] * 2)
        self.assertTrue(all("82,000" not in text and "123,456" not in text for text in descriptions))
        schemas = [json.loads(text) for text in page.text if text.startswith('{"@context"')]
        self.assertEqual(schemas[0]["description"], build_pages.DESCRIPTION)
        self.assertIn("pocindex", schemas[0]["alternateName"])
        self.assertTrue(any(tag == "section" and "data-home" in attrs and
                            "data-nosnippet" in attrs for tag, attrs in page.tags))
        # No snippet of the page quotes a number that the next build changes.
        numbers = [attrs for _, attrs in page.tags if attrs.get("data-fresh") in {"count", "exploited", "refreshed"} or attrs.get("id") == "years"]
        self.assertEqual([("data-nosnippet" in attrs) for attrs in numbers], [True] * 4)

    def test_untrusted_text_cannot_add_markup_or_end_structured_data(self) -> None:
        unsafe = '</script><script>alert("injected")</script>'
        with patch.object(build_pages, "DESCRIPTION", unsafe):
            page = ParsedPage(self.render())
        scripts = [attrs for tag, attrs in page.tags if tag == "script"]
        self.assertEqual([attrs.get("type") or attrs.get("src", "inline").split("?")[0] for attrs in scripts],
                         ["application/ld+json", "inline", "/logic.js", "/page.js", "inline"])
        schemas = [json.loads(text) for text in page.text if text.startswith('{"@context"')]
        self.assertEqual(schemas[0]["description"], unsafe)

    def test_inconsistent_feed_counts_fail_the_build(self) -> None:
        with self.assertRaisesRegex(ValueError, "counts disagree"):
            build_pages.homepage([], {}, {"total_cves": 1, "with_pocs": 1})


class AssessmentRenderingTests(unittest.TestCase):
    def test_pending_record_page_keeps_public_pocs_visible(self) -> None:
        entry = {"cve": "CVE-2026-109618", "desc": "Official CVE details are pending.",
                 "metadata_pending": True, "poc": ["https://github.com/example/php2shell-poc"]}
        data = {"cves": [entry], "meta": {}, "epss": {}, "kev": {}, "nuclei": {},
                "repo_meta": {}, "related": {}, "lastmod": {entry["cve"]: "2026-10-21"}}
        markup = build_pages.page(entry, data)
        self.assertIn('<p class="cve-desc">Official CVE details are pending.</p>', markup)
        self.assertNotIn('class="verdict"', markup)
        self.assertEqual(re.findall(r"<dt>([^<]*)</dt>", markup), ["Official records"])
        for record in ("https://www.cve.org/CVERecord?id=", "https://nvd.nist.gov/vuln/detail/"):
            self.assertIn(f'<a href="{record}{entry["cve"]}" rel="noopener" target="_blank">', markup)
        self.assertIn('href="https://github.com/example/php2shell-poc"', markup)

    def test_an_exploit_is_listed_once_however_its_address_is_written(self) -> None:
        listed = "https://www.exploit-db.com/exploits/20605"
        captured = "https://www.example.org/poc.html"
        module = "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/widget.rb"
        raw = module.replace("github.com", "raw.githubusercontent.com").replace("/blob", "")
        entry = {"cve": "CVE-2026-1234", "desc": "Flaw.", "msf": [module], "edb": [listed, "http://Exploit-DB.com/exploits/20605"], "poc": [
            raw, raw.replace("master", "6.4"), "http://www.exploit-db.com/exploits/20605/", "https://github.com/owner/poc", "http://example.org/poc.html",
            captured, "https://example.org:8443/poc.html"]}
        archives = {captured: {"url": f"https://web.archive.org/web/20261021100000/{captured}",
                               "timestamp": "20261021100000", "cves": [entry["cve"]]}}
        build_site.share_snapshots([entry], archives)
        data = {"cves": [entry], "epss": {}, "kev": {}, "nuclei": {}, "repo_meta": {}, "related": {},
                "meta": {entry["cve"]: {"advisories": [["http://exploit-db.com/exploits/20605", []], ["https://example.org/advisory", []],
                                                         ["https://github.com/Owner/PoC#readme", []]]}},
                "lastmod": {entry["cve"]: "2026-10-21"}, "archives": archives}
        markup = build_pages.page(entry, data)
        self.assertEqual(re.findall(r'<span class="poc-name"><a href="([^"]*)"', markup),
                         [module, listed, "https://github.com/owner/poc", raw.replace("master", "6.4"),
                          "http://example.org/poc.html", "https://example.org:8443/poc.html"])
        self.assertIn("<h2>6 public exploits</h2>", markup)
        # The copy was taken under the address that is not shown.
        self.assertIn('aria-label="snapshot of example.org/poc.html on the Wayback Machine', markup)
        self.assertIn("<h2>1 CVE reference</h2>", markup)
        self.assertEqual(build_pages.link_count(entry), 6)

    def test_two_files_of_one_name_show_their_folders(self) -> None:
        base = "https://github.com/helloexp/0day/tree/master"
        rows = "".join(build_pages.link_rows([
            f"https://web.archive.org/web/20250102030405/{base}/00-CVE_EXP/CVE-2020-1472", f"{base}/97-Windows/CVE-2020-1472",
            f"{base}/00-CVE_EXP/CVE-2020-0001", "https://github.com/github/securitylab/tree/main/SecurityExploits/CVE-2020-0001",
        ], {}, trusted=True, collection=True))
        self.assertEqual(re.findall(r'<a [^>]*>([^<]*)</a><span class="poc-tag">([^<]*)<', rows), [
            ("CVE-2020-0001", "github/securitylab"), ("CVE-2020-0001", "helloexp/0day"),
            ("00-CVE_EXP/CVE-2020-1472", "helloexp/0day"), ("97-Windows/CVE-2020-1472", "helloexp/0day")])

    def test_a_reference_is_listed_once_and_a_snapshot_is_never_lost(self) -> None:
        original, vendor = "http://example.org/poc.html", "http://example.org/advisory"
        snapshot = f"https://web.archive.org/web/20261021100000/{original}"
        for exploit, references, shown in (
            (original, [[snapshot, []]], [(snapshot, "", "")]),
            (snapshot, [[original, []], [snapshot, []]], []),
            (original, [[vendor, ["Reference"]], ["https://www.example.org/advisory/", ["Vendor Advisory"]]],
             [(vendor, "Reference, Vendor Advisory", "Vendor")]),
            (original, [["https://lists.example.org/a%40b/1", []], ["https://lists.example.org/a@b/1", []]],
             [("https://lists.example.org/a%40b/1", "", "")]),
        ):
            entry = {"cve": "CVE-2026-1234", "desc": "Flaw.", "poc": [exploit]}
            markup = build_pages.page(entry, {"epss": {}, "kev": {}, "nuclei": {}, "repo_meta": {}, "related": {},
                                              "meta": {entry["cve"]: {"advisories": references}}, "lastmod": {entry["cve"]: "2026-10-21"}})
            self.assertEqual(re.findall(r'<li><a href="([^"]*)" rel="[^"]*" target="_blank">[^<]*</a>(?:<span title="([^"]*)">([^<]*)<)?',
                                        markup), shown)
        self.assertEqual(build_pages.link_count({"poc": [original, snapshot]}), 2)
        self.assertEqual(build_pages.link_count({"poc": [snapshot, original]}), 1)

    def test_a_cve_page_gives_a_long_name_in_full(self) -> None:
        source = "https://raw.githubusercontent.com/google/security-research/" + "a" * 40 + "/pocs/linux/kernelctf/exploit.c"
        for rows in (build_pages.link_rows([source], {}), build_pages.advisory_rows({source: []})):
            self.assertIn(f">{source.removeprefix('https://')}</a>", "".join(rows))

    def test_a_likelihood_is_never_rounded_to_a_certainty(self) -> None:
        entry = {"cve": "CVE-2026-1234", "desc": "Flaw.", "poc": ["https://github.com/owner/poc"]}
        for epss, shown in (([0.99999, 1.0], "99.99%, 99th percentile"), ([0.9431, 0.99], "94.31%, 99th percentile"),
                            ([0.0012, 0.12], "0.12%, 12th percentile"), ([0.0012, 0.125], "0.12%, 13th percentile")):
            data = {"cves": [entry], "meta": {}, "epss": {entry["cve"]: epss}, "kev": {}, "nuclei": {}, "repo_meta": {},
                    "related": {}, "lastmod": {entry["cve"]: "2026-10-21"}}
            with self.subTest(epss=epss):
                self.assertIn(f"<dt>EPSS</dt><dd>{shown}</dd>", build_pages.page(entry, data))

    def test_affected_names_a_vendor_once_and_lists_several_products(self) -> None:
        for vendor, product, shown in (
            (["Apple"], ["macOS"], ["Apple, macOS"]),
            (["Microsoft"], ["Microsoft Exchange Server 2016", "Microsoft Exchange Server 2019"],
             ["Microsoft Exchange Server 2016, Microsoft Exchange Server 2019"]),
            (["Iobit"], ["IObit Uninstaller"], ["IObit Uninstaller"]),
            (["helm"], ["Helm"], ["Helm"]),
            (["Go"], ["Google Chrome"], ["Go, Google Chrome"]),
            (["Apple"], ["iOS <beta>", "macOS"], ["Apple", "iOS &lt;beta&gt;", "macOS"]),
            ([], [], []),
        ):
            entry = {"cve": "CVE-2026-1234", "desc": "Flaw.", "poc": ["https://github.com/owner/poc"],
                     "vendor": vendor, "product": product}
            data = {"cves": [entry], "meta": {}, "epss": {}, "kev": {}, "nuclei": {}, "repo_meta": {}, "related": {},
                    "lastmod": {entry["cve"]: "2026-10-21"}}
            with self.subTest(vendor=vendor, product=product):
                found = re.search(r"<dt>Affected</dt>((?:<dd>[^<]*</dd>)+)", build_pages.page(entry, data))
                self.assertEqual(re.findall(r"<dd>([^<]*)</dd>", found[1]) if found else [], shown)

    def test_sentences_that_stick_together_get_their_space_back(self) -> None:
        for text, shown in (
                ("to trigger this vulnerability.This issue affects it", "to trigger this vulnerability. This issue affects it"),
                ("run code (as root).An attacker\n\n can. However, no", "run code (as root). An attacker can. However, no"),
                ("Is it safe?It is not!Users should", "Is it safe? It is not! Users should"),
                ("the victim\u2019s rights.Please see", "the victim\u2019s rights. Please see")):
            with self.subTest(text=text):
                self.assertEqual(build_pages.prose(text), shown)
        # A name with a dot in it is not the end of a sentence.
        for text in ("calls subprocess.Popen to start", "a google.protobuf.Any value", "e.Parameter.In without a check", "System.Text.Json is safe",
                     "exploited by the Santy.A worm", "found in Zend.To up to 6.10", "in index.html.The end", "version 2.4.The end", "ASP.NET, or .NET", ""):
            with self.subTest(text=text):
                self.assertEqual(build_pages.prose(text), text)
        self.assertEqual(build_pages.prose(None), "")
        entry = {"cve": "CVE-2026-1234", "desc": "A flaw in a widget.This allows more", "poc": ["https://example.org/poc"]}
        self.assertIn("<p class=\"cve-desc\">A flaw in a widget. This allows more</p>", build_pages.page(entry, {"meta": {}, "epss": {}, "kev": {}, "nuclei": {}, "repo_meta": {}, "related": {}, "lastmod": {entry["cve"]: "2026-10-07"}}))

    def test_a_description_that_is_the_title_is_printed_once(self) -> None:
        entry = {"cve": "CVE-2021-26855", "title": "Exchange Server Flaw", "poc": ["https://github.com/owner/poc"]}
        for desc, shown in (("Exchange Server Flaw.", []), ("Exchange Server  Flaw\n", []), ("Exchange Server Flaw in OWA.", ["Exchange Server Flaw in OWA."])):
            data = {"cves": [entry], "meta": {}, "epss": {}, "kev": {}, "nuclei": {}, "repo_meta": {}, "related": {},
                    "lastmod": {entry["cve"]: "2026-10-21"}}
            with self.subTest(desc=desc):
                markup = build_pages.page({**entry, "desc": desc}, data)
                self.assertEqual(re.findall(r'<p class="cve-desc">([^<]*)</p>', markup), shown)
                self.assertIn('<p class="lead">Exchange Server Flaw</p>', markup)

    def test_zero_cvss_score_is_the_rating_and_beats_a_template(self) -> None:
        entry = {"cve": "CVE-1999-0497", "poc": ["https://example.com/poc"]}
        data = {
            "cves": [entry],
            "meta": {entry["cve"]: {"cvss": [[
                "2.0", 0.0, "LOW", "AV:N/AC:L/Au:N/C:N/I:N/A:N", "nvd@nist.gov", "Primary",
            ]]}},
            "epss": {}, "kev": {}, "nuclei": {}, "repo_meta": {}, "related": {},
            "lastmod": {entry["cve"]: "2026-10-06"},
        }
        markup = build_pages.page(entry, data)
        self.assertIn('<p class="rating">0.0 Low</p>', markup)
        # A single assessment is the rating already: the facts add who gave it and why.
        self.assertIn('<dt>CVSS 2.0 NVD</dt><dd><code class="only">AV:N/AC:L/Au:N/C:N/I:N/A:N</code></dd>', markup)
        data["meta"][entry["cve"]]["cvss"].append(["3.1", 5.3, "MEDIUM", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "GitHub"])
        both = build_pages.page(entry, data)
        self.assertIn("<dd>0.0 Low<code>AV:N/AC:L/Au:N/C:N/I:N/A:N</code></dd>", both)
        self.assertIn("<dt>CVSS 3.1 GitHub</dt><dd>5.3 Medium<code>", both)
        data["meta"][entry["cve"]]["cvss"][:] = [["2.0", 0.0, "LOW", "", "nvd@nist.gov"]]
        self.assertIn("<dt>CVSS 2.0 NVD</dt><dd>0.0 Low</dd>", build_pages.page(entry, data))
        data["nuclei"] = {entry["cve"]: {"severity": "critical", "cvss": 9.8}}
        self.assertIn('<p class="rating">0.0 Low</p>', build_pages.page(entry, data))
        self.assertIn('<span class="score">0.0</span>', build_pages.hub_pages([entry], {**data, "today": "2026-10-06"})
                      ["pages"]["CVE-1999-0xxx.html"])

    def test_a_template_rates_a_cve_nobody_scored_wherever_it_is_listed(self) -> None:
        import build_site
        entry = {"cve": "CVE-2018-10818", "title": "Widget flaw", "poc": ["https://example.com/poc"]}
        for template, page, listed in (
            ({"severity": "critical", "cvss": 9.8}, "9.8 Critical", 9.8), ({"severity": "critical"}, "Critical", None),
            ({"severity": "unknown", "cvss": 9.8}, None, None), (None, None, None),
        ):
            with self.subTest(template=template):
                data = {"meta": {}, "epss": {}, "kev": {}, "nuclei": {entry["cve"]: template} if template else {},
                        "repo_meta": {}, "related": {}, "lastmod": {entry["cve"]: "2026-10-06"}, "today": "2026-10-06"}
                self.assertEqual(re.findall(r'<p class="rating">([^<]*)</p>', build_pages.page(entry, data)), [page] if page else [])
                block = build_pages.hub_pages([entry], data)["pages"]["CVE-2018-10xxx.html"]
                self.assertEqual('<span class="score is-high">9.8</span>' in block, listed == 9.8)
                row = {"cve": entry["cve"]}
                build_site.describe([row], [entry], {}, data["nuclei"])
                self.assertEqual(row, {"cve": entry["cve"], "title": "Widget flaw", "cvss": listed})

    def test_vectors_drop_undefined_metrics_and_can_break(self) -> None:
        base = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.assertEqual(build_pages.vector_text("AV:N/AC:L/Au:N/C:P/I:P/A:P"), "AV:N/AC:L/Au:N/C:P/I:P/A:P")
        self.assertEqual(build_pages.vector_text(base), base.replace("/", "/<wbr>"))
        self.assertEqual(build_pages.vector_text(base + "/E:X/RL:X/MAV:X"), base.replace("/", "/<wbr>"))
        self.assertEqual(build_pages.vector_text(base + "/E:H"), (base + "/E:H").replace("/", "/<wbr>"))
        self.assertEqual(build_pages.vector_text(None), "")
        self.assertNotIn("<b>", build_pages.vector_text("<b>"))

    def test_long_lists_fold_after_their_first_rows(self) -> None:
        for count, folded in ((25, 0), (26, 1), (60, 35)):
            with self.subTest(count=count):
                # Two repositories share every star count, so ties need their order too.
                links = [f"https://github.com/owner/poc-{number:02}" for number in range(count)]
                stars = {f"owner/poc-{number:02}": [number // 2, "2026-01-01"] for number in range(count)}
                entry = {"cve": "CVE-2026-1234", "desc": "Widget flaw", "poc": links}
                markup = build_pages.page(entry, {"meta": {}, "epss": {}, "kev": {}, "nuclei": {}, "repo_meta": stars, "related": {},
                                                  "lastmod": {entry["cve"]: "2026-10-06"},
                                                  "archives": {links[0]: {"files": [saved_file(raw_file("a.py", "owner/poc-00"))]}}})
                self.assertIn(f"<h2>{count} public exploits</h2>", markup)
                shown, _, rest = markup.partition('<details class="rest">')
                order = sorted(links, key=lambda link: (-stars[link[19:]][0], link))
                rows = r'<li><span class="poc-name"><a href="([^"]+)"'
                self.assertEqual(re.findall(rows, shown) + re.findall(rows, rest), order)
                self.assertEqual(len(re.findall(rows, rest)), folded)
                self.assertEqual(rest.startswith(f"<summary>{folded} more</summary>"), folded > 0)
                self.assertEqual(markup.count('<details class="sources"'), 1)

    def test_exploits_are_grouped_by_the_source_that_publishes_them(self) -> None:
        entry = {"cve": "CVE-2026-1234", "desc": "Widget flaw", "edb": ["https://www.exploit-db.com/exploits/50592"],
                 "msf": ["https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/widget.rb"],
                 "poc": ["https://github.com/owner/poc", "https://packetstormsecurity.com/files/1/widget.html",
                         "https://web.archive.org/web/20240101120000/https://github.com/owner/gone",
                         "https://gist.github.com/owner/0123"]}
        data = {"meta": {}, "epss": {}, "kev": {}, "nuclei": {}, "repo_meta": {}, "related": {},
                "lastmod": {entry["cve"]: "2026-10-06"}}

        def groups() -> list:
            return [(re.sub(r"<[^>]+>", "", name), re.findall(r'target="_blank"[^>]*>([^<]+)</a></span>', rows))
                    for name, rows in re.findall(r'<section class="group"><h3>(.*?)</h3>(.*?)</section>', build_pages.page(entry, data))]

        self.assertEqual(groups(), [
            ("Metasploit 1", ["exploits/multi/http/widget.rb"]), ("Exploit-DB 1", ["EDB-50592"]),
            ("GitHub 3", ["gist.github.com/owner/0123", "owner/gone", "owner/poc"]),
            ("Other sites 1", ["packetstormsecurity.com/files/1/widget.html"])])
        # A single source needs no count beside the page's own.
        entry = {"cve": "CVE-2026-1234", "poc": ["https://github.com/owner/poc"]}
        self.assertEqual(groups(), [("GitHub", ["owner/poc"])])

    def test_neutral_cve_references_are_nofollow_and_unnamed(self) -> None:
        poc = "https://github.com/owner/poc"
        attachment = "https://github.com/user-attachments/files/24473682/environment_newline_injection.sh"
        rfc = "https://www.rfc-editor.org/rfc/rfc9110"
        commit = "https://github.com/vendor/project/commit/0123abc"
        ghsa = "https://github.com/advisories/GHSA-2345-6789-abcd"
        product = "https://github.com/vendor/project"
        issue = "https://github.com/vendor/project/issues/7"
        release = "https://github.com/vendor/project/releases/tag/v1.2.3"
        entry = {"cve": "CVE-2026-1234", "desc": "Widget flaw", "poc": [poc]}
        rows = [["https://vendor.example/advisory", ["Vendor Advisory", "Patch", "Exploit"]],
                [commit, ["Patch", "Exploit"]], ["https://lists.example/thread", ["Third Party Advisory", "Exploit"]],
                ["https://research.example/report", ["Third Party Advisory", "CVE Record"]], [ghsa, ["GitHub Advisory"]],
                ["https://vendor.example/workaround", ["Mitigation"]], ["https://cert.example/notes/1234", ["Advisory"]],
                [product, ["Product", "CVE Record"]], [issue, ["Issue Tracking"]], [release, ["Release Notes"]],
                ["https://blog.example/analysis", ["Reference"]], ["https://cna.example/record", ["CVE Record"]],
                ["https://research.example/reproduction", ["Exploit", "CVE Record"]],
                [attachment, ["Exploit"]], [rfc, ["Exploit"]], ["https://archive.example/untagged", []], [poc, ["Exploit"]]]
        data = {"cves": [entry], "meta": {entry["cve"]: {"advisories": rows}}, "epss": {}, "kev": {}, "nuclei": {},
                "repo_meta": {}, "related": {}, "lastmod": {entry["cve"]: "2026-10-29"}}
        markup = build_pages.page(entry, data)
        self.assertNotIn("Security advisories", markup)
        references = markup.split("<h2>16 CVE references</h2>", 1)[1].split("</ul>", 1)[0]
        self.assertEqual(re.findall(r'<li><a href="([^"]+)" rel="([^"]+)" target="_blank">[^<]*</a>'
                                    r'(?:<span title="([^"]*)">([A-Z][a-z]+)</span>)?</li>', references), [
            ("https://archive.example/untagged", "nofollow noopener", "", ""),
            ("https://blog.example/analysis", "nofollow noopener", "", ""),
            ("https://cert.example/notes/1234", "noopener", "Advisory", "Advisory"),
            ("https://cna.example/record", "nofollow noopener", "", ""),
            (ghsa, "noopener", "GitHub Advisory", "Advisory"),
            (attachment, "nofollow noopener", "", ""),
            (product, "nofollow noopener", "", ""),
            (commit, "noopener", "Patch, Exploit", "Patch"),
            (issue, "nofollow noopener", "", ""),
            (release, "nofollow noopener", "", ""),
            ("https://lists.example/thread", "noopener", "Third Party Advisory, Exploit", "Advisory"),
            ("https://research.example/report", "noopener", "Third Party Advisory, CVE Record", "Advisory"),
            ("https://research.example/reproduction", "nofollow noopener", "", ""),
            ("https://vendor.example/advisory", "noopener", "Vendor Advisory, Patch, Exploit", "Vendor"),
            ("https://vendor.example/workaround", "noopener", "Mitigation", "Advisory"),
            (rfc, "nofollow noopener", "", ""),
        ])
        # The listed PoC keeps its own section and count, and is not repeated as a reference.
        self.assertIn("<title>CVE-2026-1234: 1 public PoC exploit. Widget flaw | PoC Index</title>", markup)
        self.assertIn('<h2>1 public exploit</h2>\n<section class="group"><h3>GitHub</h3><ul class="cve-links"><li>'
                      f'<span class="poc-name"><a href="{poc}" rel="nofollow noopener" target="_blank">owner/poc</a></span>', markup)

    def test_ibm_assessment_names_its_scorer(self) -> None:
        row = ["3.0", 7.1, "HIGH", "", "psirt@us.ibm.com", "Secondary"]
        self.assertEqual(build_pages.assessor(row), "IBM")
        for address, name in (("nvd@nist.gov", "NVD"), ("ics-cert@hq.dhs.gov", "ICS-CERT"), ("psirt@paloaltonetworks.com", "Palo Alto Networks"),
                              ("security@zyxel.com", "Zyxel"), ("security@f5.com", "F5"), ("8254265b-2729-46b6-b9e3-3dfca2d5bfca", "CNA")):
            self.assertEqual(build_pages.assessor([*row[:4], address, "Secondary"]), name)


class RepositoryMetadataTests(unittest.TestCase):
    def test_repository_links_sort_by_stars_without_name_priority(self) -> None:
        named = "https://github.com/owner/CVE-2021-1675"
        alias = "https://github.com/nemo-wq/PrintNightmare-CVE-2021-34527"
        unknown = "https://github.com/owner/unknown"
        row = build_pages.link_rows([named, unknown, alias], {
            "owner/cve-2021-1675": [0, "2026-10-21"],
            "nemo-wq/printnightmare-cve-2021-34527": [177, "2021-06-29"],
        })
        self.assertEqual([re.search(r'href="([^"]+)"', markup).group(1) for markup in row], [alias, named, unknown])

    def test_repository_advisories_do_not_inherit_repository_metadata(self) -> None:
        url = "https://github.com/vendor/project/security/advisories/GHSA-1234"
        row, = build_pages.link_rows([url], {"vendor/project": [5000, "2026-10-06"]})
        self.assertIn(f'href="{url}"', row)
        self.assertNotIn("★", row)
        self.assertIsNone(build_pages.owner_of(url))

    def test_repository_metadata_is_shown_for_repository_paths(self) -> None:
        metadata = {"owner/repo": [123, "2026-10-06", "2025-01-01"]}
        for suffix in ("", "/blob/main/poc.py", "/tree/main", ".git"):
            url = f"https://github.com/Owner/Repo{suffix}"
            with self.subTest(url=url):
                row, = build_pages.link_rows([url], metadata)
                self.assertIn(f'href="{url}"', row)
                self.assertIn('<span class="poc-stars">123 <span class="star">★</span></span>'
                              '<span class="poc-age" title="Last push">2026-10-06</span>', row)

    def test_pinned_file_links_show_distinct_filenames(self) -> None:
        revision = "a6f10a8397f0460c8b8cadab7676b0b433fae9d9"
        base = f"https://github.com/ananyadwivedi1010/INE_Assignment/blob/{revision}/scripts/"
        row = build_pages.link_rows([base + "validate_cgi_handling.py", base + "validate_traversal.py"], {})
        self.assertIn(">ananyadwivedi1010/INE_Assignment/scripts/validate_cgi_handling.py</a>", row[0])
        self.assertIn(">ananyadwivedi1010/INE_Assignment/scripts/validate_traversal.py</a>", row[1])

    def test_a_linked_file_is_named_by_its_place_in_the_repository(self) -> None:
        for link, label in (("owner/poc/blob/main/Online%20Exam/xss.md", "owner/poc/Online Exam/xss.md"),
                            ("owner/poc/tree/master/cve", "owner/poc/cve"), ("owner/poc/tree/main", "owner/poc"),
                            ("owner/poc", "owner/poc"), ("owner/poc/issues/7", "owner/poc/issues/7"),
                            ("owner/poc/blob/main/%3Cb%3E.md", "owner/poc/&lt;b&gt;.md")):
            row, = build_pages.link_rows([f"https://github.com/{link}"], {})
            with self.subTest(link=link):
                self.assertIn(f'<a href="https://github.com/{link}" rel="nofollow noopener" target="_blank">{label}</a>', row)

    def test_links_without_repository_metadata_are_still_rendered(self) -> None:
        url = "https://example.com/advisory"
        row, = build_pages.link_rows([url], {})
        self.assertIn(f'href="{url}"', row)
        self.assertNotIn("★", row)


class WaybackTests(unittest.TestCase):
    URL = "https://github.com/owner/poc"
    STAMP = "20251021093000"
    SNAPSHOT = f"https://web.archive.org/web/{STAMP}/{URL}"
    FILES_TITLE = "Wayback Machine captures of individual files at pinned commits, not a copy of the whole repository"

    def render(self, entry: dict, archives: dict, repo_meta: dict | None = None, meta: dict | None = None) -> str:
        data = {"cves": [entry], "meta": meta or {}, "epss": {}, "kev": {}, "nuclei": {}, "repo_meta": repo_meta or {},
                "related": {}, "lastmod": {entry["cve"]: "2026-10-21"}, "archives": archives}
        return build_pages.page(entry, data)

    def test_cve_pages_link_confirmed_snapshots_and_label_lookups(self) -> None:
        other = "https://www.exploit-db.com/exploits/50592"
        advisory = "https://vendor.example/advisory"
        entry = {"cve": "CVE-2026-1234", "desc": "Widget flaw", "poc": [self.URL], "edb": [other]}
        markup = self.render(entry, {self.URL: {"url": self.SNAPSHOT, "timestamp": self.STAMP}},
                             meta={entry["cve"]: {"advisories": [[advisory, ["Vendor Advisory"]]]}})
        self.assertIn(
            f'<div class="poc-archive"><a class="wayback is-snapshot" href="{self.SNAPSHOT}" target="_blank" rel="nofollow noopener" '
            'title="Wayback Machine page snapshot, captured 2025-10-21 09:30 UTC" '
            'aria-label="snapshot of owner/poc on the Wayback Machine, captured 2025-10-21 09:30 UTC">snapshot</a></div>', markup)
        self.assertIn(
            f'<div class="poc-archive"><a class="wayback is-lookup" href="https://web.archive.org/web/*/{other}" target="_blank" '
            'rel="nofollow noopener" title="Search the Wayback Machine for captures; none confirmed" '
            'aria-label="find archive of EDB-50592 on the Wayback Machine">find archive</a></div>', markup)
        # The original stays the PoC link, counts are unchanged and advisories are not PoCs.
        self.assertIn(f'<li><span class="poc-name"><a href="{self.URL}" rel="nofollow noopener" target="_blank">owner/poc</a></span>', markup)
        self.assertIn("<title>CVE-2026-1234: 2 public PoC exploits. Widget flaw | PoC Index</title>", markup)
        advisories = markup.split("<h2>1 CVE reference</h2>", 1)[1].split("</ul>", 1)[0]
        self.assertIn(f'href="{advisory}"', advisories)
        self.assertNotIn("wayback", advisories)
        self.assertNotIn("web.archive.org/save", markup)

    def test_untrusted_snapshot_records_fall_back_to_a_lookup(self) -> None:
        url, stamp, snapshot = self.URL, self.STAMP, self.SNAPSHOT
        for record in (
            {"url": f"http://web.archive.org/web/{stamp}/{url}", "timestamp": stamp},
            {"url": f"https://web.archive.org.example/web/{stamp}/{url}", "timestamp": stamp},
            {"url": f"https://example.com/web.archive.org/web/{stamp}/{url}", "timestamp": stamp},
            {"url": f"https://user@web.archive.org/web/{stamp}/{url}", "timestamp": stamp},
            {"url": f"https://web.archive.org/save/{url}", "timestamp": stamp},
            {"url": f"https://web.archive.org/web/*/{url}", "timestamp": stamp},
            {"url": f"https://web.archive.org/web/{stamp}id_/{url}", "timestamp": stamp},
            {"url": f"https://web.archive.org/web/2025102109300/{url}", "timestamp": "2025102109300"},
            {"url": f"https://web.archive.org/web/20250230093000/{url}", "timestamp": "20250230093000"},
            {"url": f"https://web.archive.org/web/20251021240000/{url}", "timestamp": "20251021240000"},
            {"url": f"https://web.archive.org/web/19951021093000/{url}", "timestamp": "19951021093000"},
            {"url": snapshot, "timestamp": "20251021093001"},
            {"url": snapshot, "timestamp": int(stamp)},
            {"url": snapshot},
            {"url": f"https://web.archive.org/web/{stamp}/javascript:alert(1)", "timestamp": stamp},
            {"url": f"https://web.archive.org/web/{stamp}/https://example.com/poc", "timestamp": stamp},
            {"url": f"https://web.archive.org/web/{stamp}/https://github.com/owner/other", "timestamp": stamp},
            {"url": f'{snapshot}"><script>alert(1)</script>', "timestamp": stamp},
            {"url": f"{snapshot} onmouseover=alert(1)", "timestamp": stamp},
            snapshot, None, [snapshot, stamp],
        ):
            with self.subTest(record=record):
                link = build_pages.archive_link(url, "owner/poc", {url: record})
                self.assertIn(f'<a class="wayback is-lookup" href="https://web.archive.org/web/*/{url}"', link)
                self.assertNotIn("is-snapshot", link)
                self.assertNotIn("<script", link)
                self.assertNotIn("onmouseover", link)
        # Scheme and www. do not change the page; an explicit port does.
        canonical = {"url": f"https://web.archive.org/web/{stamp}/http://www.github.com/owner/poc", "timestamp": stamp}
        self.assertIn('class="wayback is-snapshot"', build_pages.archive_link(url, "owner/poc", {url: canonical}))
        changed_port = {"url": f"https://web.archive.org/web/{stamp}/http://www.github.com:80/owner/poc", "timestamp": stamp}
        self.assertIn('class="wayback is-lookup"', build_pages.archive_link(url, "owner/poc", {url: changed_port}))
        ported = "http://github.com:80/owner/poc"
        same_port = {"url": f"https://web.archive.org/web/{stamp}/http://github.com:80/owner/poc/", "timestamp": stamp}
        self.assertIn('class="wayback is-snapshot"', build_pages.archive_link(ported, "owner/poc", {ported: same_port}))
        canonical = {"url": f"https://web.archive.org/web/{stamp}/https://github.com/OWNER/POC/", "timestamp": stamp}
        self.assertIn('class="wayback is-snapshot"', build_pages.archive_link(url, "owner/poc", {url: canonical}))
        for original, changed in (
            ("https://example.com/blog/post", "https://example.com/blog/post/"),
            ("https://github.com/owner/poc/blob/main/README.md", "https://github.com/owner/poc/blob/main/README.md/"),
            (raw_file("poc.py"), raw_file("poc.py/")),
        ):
            record = {"url": f"https://web.archive.org/web/{stamp}/{changed}", "timestamp": stamp}
            self.assertIn('class="wayback is-lookup"', build_pages.archive_link(original, "poc", {original: record}))
        raw = raw_file("poc.py")
        canonical = {"url": f"https://web.archive.org/web/{stamp}/{raw.replace('/owner/poc/', '/OWNER/POC/')}",
                     "timestamp": stamp}
        self.assertIn('class="wayback is-snapshot"', build_pages.archive_link(raw, "poc", {raw: canonical}))
        anchored = f"{url}#proof"
        self.assertIn('class="wayback is-snapshot"',
                      build_pages.archive_link(anchored, "owner/poc", {anchored: {"url": snapshot, "timestamp": stamp}}))

    def test_archive_links_escape_urls_and_labels(self) -> None:
        url = "https://example.com/exploit?id=1&name='x'"
        snapshot = f"https://web.archive.org/web/{self.STAMP}/{url}"
        for archives, href, kind in (({}, f"https://web.archive.org/web/*/{url}", "is-lookup"),
                                     ({url: {"url": snapshot, "timestamp": self.STAMP}}, snapshot, "is-snapshot")):
            with self.subTest(kind=kind):
                markup = build_pages.archive_link(url, '<b>"label"</b>', archives)
                (tag, attrs), = ParsedPage(markup).tags
                self.assertEqual((tag, attrs["class"], attrs["href"]), ("a", f"wayback {kind}", href))
                self.assertIn('<b>"label"</b>', attrs["aria-label"])
                self.assertNotIn("<b>", markup)

    def test_archived_fallbacks_link_their_snapshot_under_the_original_name(self) -> None:
        original = "https://github.com/owner/gone-poc"
        fallback = f"https://web.archive.org/web/20240101120000/{original}"
        live = "https://github.com/owner/live"
        collection = "https://github.com/google/security-research/tree/master/pocs/linux/kernelctf/CVE-2024-26642_lts"
        entry = {"cve": "CVE-2026-1234", "desc": "Widget flaw", "poc": [live, fallback],
                 "collections": [f"https://web.archive.org/web/20240101120000/{collection}"]}
        markup = self.render(entry, {original: {"url": fallback, "timestamp": "20240101120000"}},
                             {"owner/gone-poc": [50, "2024-01-01"], "owner/live": [10, "2026-10-01"]})
        stamp = ('<span class="wayback is-archived" title="Wayback Machine page snapshot captured 2024-01-01 12:00 UTC, '
                 'linked in place of the original" aria-hidden="true">archived</span>')
        rows = re.findall(r'<li><span class="poc-name"><a href="([^"]*)"([^>]*)>([^<]*)</a>(.*?)</span>'
                          r'<div class="poc-archive">(.*?)</div>(.*?)</li>', markup)
        cells = ('<span class="poc-stars">{} <span class="star">★</span></span><span class="poc-age" title="Last push">{}</span>')
        # Ranked, named and measured as the original, linked to the snapshot.
        self.assertEqual(rows, [
            (f"https://web.archive.org/web/20240101120000/{collection}",
             ' rel="noopener" target="_blank" aria-label="linux/kernelctf/CVE-2024-26642_lts, archived page snapshot '
             'captured 2024-01-01 12:00 UTC"',
             "linux/kernelctf/CVE-2024-26642_lts", '<span class="poc-tag">google/security-research</span>', stamp, ""),
            (fallback, ' rel="nofollow noopener" target="_blank" '
                       'aria-label="owner/gone-poc, archived page snapshot captured 2024-01-01 12:00 UTC"',
             "owner/gone-poc", "", stamp, cells.format(50, "2024-01-01")),
            (live, ' rel="nofollow noopener" target="_blank"', "owner/live", "",
             f'<a class="wayback is-lookup" href="https://web.archive.org/web/*/{live}" target="_blank" rel="nofollow noopener" '
             'title="Search the Wayback Machine for captures; none confirmed" '
             'aria-label="find archive of owner/live on the Wayback Machine">find archive</a>', cells.format(10, "2026-10-01")),
        ])
        self.assertNotIn(f'href="{original}"', markup)
        self.assertNotIn(f'href="{collection}"', markup)
        self.assertNotIn("/web/*/https://web.archive.org", markup)
        self.assertIn("3 public PoC exploits", markup)

    def test_one_file_saved_at_two_commits_is_told_apart_by_them(self) -> None:
        def names(*files: str) -> list:
            archives = {self.URL: {"files": [saved_file(file) for file in files]}}
            return re.findall(r'aria-label="([^"]*) of owner/poc, [^"]*">(?:<span>([^<]*)</span> )?([^<]+)</a>',
                              build_pages.source_files(self.URL, "owner/poc", archives))
        # A name read aloud starts with what is shown.
        self.assertEqual(names(raw_file("poc.py"), raw_file("poc.py", commit="f" * 40)),
                         [("0123456 poc.py", "0123456", "poc.py"), ("fffffff poc.py", "fffffff", "poc.py")])
        self.assertEqual(names(raw_file("poc.py"), raw_file("run.sh", commit="f" * 40)),
                         [("poc.py at commit 0123456", "", "poc.py"), ("run.sh at commit fffffff", "", "run.sh")])

    def test_cve_pages_disclose_saved_files_beside_snapshots_and_lookups(self) -> None:
        pending = "https://github.com/Owner/Other-PoC"
        report = "https://hackerone.com/reports/123456"
        newest, spaced, report_json = (saved_file(raw_file("poc.py")), saved_file(raw_file("src/exploit%20one.py")),
                                       saved_file(f"{report}.json"))
        entry = {"cve": "CVE-2026-1234", "desc": "Widget flaw", "poc": [self.URL, pending, report]}
        markup = self.render(entry, {
            # One capture per file, the latest, however often the record lists it.
            self.URL: {"url": self.SNAPSHOT, "timestamp": self.STAMP,
                       "files": [spaced, saved_file(raw_file("poc.py"), "20261021120000"), newest, newest]},
            # A page whose own snapshot is still pending.
            pending: {"files": [saved_file(raw_file("run.sh", "owner/other-poc"))]},
            report: {"files": [report_json]},
            # Each file is also listed under its own original, which is no row.
            newest["original"]: {"url": newest["url"], "timestamp": newest["timestamp"]},
        })
        self.assertIn(
            'aria-label="snapshot of owner/poc on the Wayback Machine, captured 2025-10-21 09:30 UTC">snapshot</a>'
            f'<details class="sources" style="--files:2" data-sources="{self.URL}"><summary title="{self.FILES_TITLE}" '
            'aria-label="2 files saved from owner/poc">2 files</summary><div class="sources-list">'
            f'<a href="{newest["url"]}" target="_blank" rel="nofollow noopener" '
            'title="Wayback Machine capture of poc.py at commit 0123456, 2026-10-22 16:10 UTC" '
            'aria-label="poc.py at commit 0123456 of owner/poc, Wayback Machine capture 2026-10-22 16:10 UTC">poc.py</a>'
            f'<a href="{spaced["url"]}" target="_blank" rel="nofollow noopener" '
            'title="Wayback Machine capture of src/exploit one.py at commit 0123456, 2026-10-22 16:10 UTC" '
            'aria-label="src/exploit one.py at commit 0123456 of owner/poc, Wayback Machine capture 2026-10-22 16:10 UTC">'
            "src/exploit one.py</a></div></details></div></li>", markup)
        self.assertNotIn("20261021120000", markup)
        self.assertIn(
            f'find archive</a><details class="sources" style="--files:1" data-sources="{pending}">'
            f'<summary title="{self.FILES_TITLE}" aria-label="1 file saved from Owner/Other-PoC">1 file</summary>', markup)
        self.assertIn(
            f'find archive</a><details class="sources" style="--files:1" data-sources="{report}">'
            f'<summary title="Wayback Machine capture of the report JSON" aria-label="1 file saved from hackerone.com/reports/123456">1 file</summary>'
            f'<div class="sources-list"><a href="{report_json["url"]}" target="_blank" rel="nofollow noopener" '
            'title="Wayback Machine capture of 123456.json, the report JSON, 2026-10-22 16:10 UTC" '
            'aria-label="123456.json, the report JSON of hackerone.com/reports/123456, Wayback Machine capture 2026-10-22 16:10 UTC">'
            "123456.json</a></div></details></div></li>", markup)
        # Saved files are no PoCs of their own, and nothing saved is looked up again.
        self.assertIn("<title>CVE-2026-1234: 3 public PoC exploits. Widget flaw | PoC Index</title>", markup)
        self.assertEqual(markup.count('class="wayback '), 3)
        self.assertEqual(markup.count("<details "), 3)
        self.assertNotRegex(markup, r"/web/\*/https://(?:web\.archive\.org|raw\.githubusercontent\.com|hackerone\.com/reports/123456\.json)")

    def test_bad_page_capture_keeps_its_valid_saved_file(self) -> None:
        saved = saved_file(raw_file("poc.py"))
        wrong = f"https://web.archive.org/web/{self.STAMP}/https://github.com/owner/other"
        entry = {"cve": "CVE-2026-1234", "desc": "Widget flaw", "poc": [self.URL]}
        markup = self.render(entry, {self.URL: {"url": wrong, "timestamp": self.STAMP, "files": [saved]}})
        self.assertIn('class="wayback is-lookup"', markup)
        self.assertIn(f'href="{saved["url"]}"', markup)

    def test_saved_files_must_be_captures_of_the_linked_pages_own_files(self) -> None:
        good = saved_file(raw_file("poc.py"))
        stamp = good["timestamp"]

        def disclosed(parent: str, files: object) -> str:
            return build_pages.source_files(parent, "label", {parent: {"files": files}})

        # GitHub names repositories without regard to case or a .git suffix.
        for parent in (self.URL, "https://github.com/Owner/POC.git", "https://www.github.com/owner/poc/blob/main/README.md"):
            with self.subTest(parent=parent):
                self.assertIn("1 file</summary>", disclosed(parent, [good]))
        for file in (
            saved_file(raw_file("poc.py", "owner/other")),
            saved_file(raw_file("poc.py", "other/poc")),
            saved_file(raw_file("poc.py", commit="main")),
            saved_file(raw_file("poc.py", commit=COMMIT[1:])),
            saved_file(raw_file("poc.py", commit=COMMIT.upper())),
            # A dot segment would open another repository's file.
            saved_file(raw_file(f"../../other/poc/{COMMIT}/poc.py")),
            saved_file(raw_file("%2e%2E/poc.py")),
            saved_file(raw_file("./poc.py")),
            saved_file(raw_file("src//poc.py")),
            saved_file(raw_file("poc.py?token=1")),
            saved_file(raw_file("poc.py#L1")),
            saved_file(f"http://raw.githubusercontent.com/owner/poc/{COMMIT}/poc.py"),
            saved_file(f"https://raw.githubusercontent.com.example/owner/poc/{COMMIT}/poc.py"),
            saved_file(f"https://gist.githubusercontent.com/owner/poc/raw/{COMMIT}/poc.py"),
            saved_file(f"https://github.com/owner/poc/blob/{COMMIT}/poc.py"),
            saved_file(f"https://example.com/owner/poc/{COMMIT}/poc.py"),
            saved_file("https://hackerone.com/reports/123456.json"),
            # An archive link is never saved again.
            saved_file(good["url"]),
            {**good, "url": saved_file(raw_file("other.py"))["url"]},
            {**good, "url": f"https://web.archive.org/web/{stamp}/https://example.com/owner/poc/{COMMIT}/poc.py"},
            {**good, "timestamp": "20261022161014"},
            {**good, "timestamp": int(stamp)},
            {**good, "url": f"https://web.archive.org/web/{stamp}id_/{good['original']}"},
            {**good, "url": f"https://web.archive.org/web/*/{good['original']}"},
            {**good, "url": f"http://web.archive.org/web/{stamp}/{good['original']}"},
            {**good, "url": f"https://web.archive.org/web/20250230093000/{good['original']}", "timestamp": "20250230093000"},
            {"url": good["url"], "timestamp": stamp},
            good["url"], None, [good],
        ):
            with self.subTest(file=file):
                self.assertEqual(disclosed(self.URL, [file]), "")
        for files in (good, "files", None, {}):
            with self.subTest(files=files):
                self.assertEqual(disclosed(self.URL, files), "")
        # Advisories, gists, other hosts and files themselves hold no repository files.
        for parent in ("https://github.com/owner/poc/security/advisories/GHSA-1234-5678-9abc",
                       "https://gist.github.com/owner/0123", "https://example.com/owner/poc",
                       raw_file("poc.py", commit="main"), raw_file(f"../../other/poc/{COMMIT}/poc.py")):
            with self.subTest(parent=parent):
                self.assertEqual(disclosed(parent, [good]), "")
        # A HackerOne report holds its own report JSON and nothing else.
        report_json = saved_file("https://hackerone.com/reports/123456.json")
        for parent in ("https://hackerone.com/reports/123456", "https://www.hackerone.com/reports/123456/",
                       "https://hackerone.com/reports/123456?subject=x"):
            with self.subTest(parent=parent):
                self.assertIn("1 file</summary>", disclosed(parent, [report_json]))
        for parent, file in (
            ("https://hackerone.com/reports/123456", saved_file("https://hackerone.com/reports/654321.json")),
            ("https://hackerone.com/reports/123456", saved_file("https://hackerone.example/reports/123456.json")),
            ("https://hackerone.com/reports/123456", saved_file("https://hackerone.com/reports/123456")),
            ("https://hackerone.com/reports/123456", saved_file("https://hackerone.com/reports/123456.json?x=1")),
            ("https://hackerone.com/reports/123456", good),
            ("https://hackerone.com/reports/123456.json", report_json),
            ("https://hackerone.com/bugs?report_id=123456", report_json),
            ("https://example.com/reports/123456", report_json),
        ):
            with self.subTest(parent=parent, file=file):
                self.assertEqual(disclosed(parent, [file]), "")

    def test_saved_file_names_links_and_labels_are_escaped(self) -> None:
        odd = saved_file(raw_file("x%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E/it's.py"))
        malformed = saved_file(raw_file("100%.py"))
        markup =build_pages.source_files(self.URL, '<b>"label"</b>', {self.URL: {"files": [odd, malformed]}})
        page = ParsedPage(markup)
        self.assertEqual([tag for tag, _ in page.tags], ["details", "summary", "div", "a", "a"])
        self.assertEqual(page.tags[1][1]["aria-label"], '2 files saved from <b>"label"</b>')
        links = [attrs for tag, attrs in page.tags if tag == "a"]
        self.assertEqual([attrs["href"] for attrs in links], [malformed["url"], odd["url"]])
        self.assertEqual(links[1]["aria-label"], 'x"><img src=x onerror=alert(1)>/it\'s.py at commit 0123456 of '
                                                 '<b>"label"</b>, Wayback Machine capture 2026-10-22 16:10 UTC')
        # A malformed escape is shown as written.
        self.assertEqual(page.text[1:], ["100%.py", 'x"><img src=x onerror=alert(1)>/it\'s.py'])
        self.assertNotIn("<img", markup)
        self.assertNotIn("<b>", markup)

    def test_archived_fallbacks_disclose_their_original_saved_files_once(self) -> None:
        original = "https://github.com/owner/gone-poc"
        fallback = f"https://web.archive.org/web/20240101120000/{original}"
        exploit = saved_file(raw_file("exploit.c", "owner/gone-poc"))
        listed, helper = saved_file(raw_file("poc.py")), saved_file(raw_file("helper.py"))
        entry = {"cve": "CVE-2026-1234", "desc": "Widget flaw", "poc": [fallback, self.URL, listed["original"]]}
        archives = {original: {"url": fallback, "timestamp": "20240101120000", "files": [exploit]},
                    self.URL: {"files": [listed, helper]},
                    listed["original"]: {"url": listed["url"], "timestamp": listed["timestamp"]}}
        markup = self.render(entry, archives)
        self.assertIn('linked in place of the original" aria-hidden="true">archived</span>'
                      f'<details class="sources" style="--files:1" data-sources="{fallback}"><summary', markup)
        self.assertIn(f'<a href="{exploit["url"]}" target="_blank" rel="nofollow noopener" '
                      'title="Wayback Machine capture of exploit.c at commit 0123456, 2026-10-22 16:10 UTC" '
                      'aria-label="exploit.c at commit 0123456 of owner/gone-poc, Wayback Machine capture '
                      '2026-10-22 16:10 UTC">exploit.c</a>', markup)
        # The lost original is never linked, and no capture is looked up again.
        self.assertNotIn(f'href="{original}"', markup)
        self.assertNotRegex(markup, r"/web/\*/https://(?:web\.archive\.org|raw\.githubusercontent\.com)")
        # poc.py has a row and a snapshot of its own, so its page discloses only helper.py.
        self.assertIn('aria-label="1 file saved from owner/poc">1 file</summary>', markup)
        self.assertIn(f'<a href="{helper["url"]}"', markup)
        self.assertEqual(markup.count(f'href="{listed["url"]}"'), 1)
        self.assertIn("3 public PoC exploits", markup)
        # The page's fingerprint follows the files it shows.
        data = {"today": "2026-10-21", "meta": {}, "nuclei": {}, "kev": {}, "repo_meta": {}}
        without = {**archives, original: {"url": fallback, "timestamp": "20240101120000"}}
        self.assertNotEqual(build_pages.content_state(entry, {**data, "archives": archives}, {})[0],
                            build_pages.content_state(entry, {**data, "archives": without}, {})[0])

    def test_pinned_raw_fallbacks_disclose_their_sibling_files_once(self) -> None:
        primary, helper, readme = (saved_file(raw_file("poc.py")), saved_file(raw_file("helper.py")),
                                   saved_file(raw_file("README.md")))
        unrelated, traversal = (saved_file(raw_file("helper.py", "other/poc")),
                                saved_file(raw_file(f"../../other/poc/{COMMIT}/poc.py")))
        archives = {primary["original"]: {"url": primary["url"], "timestamp": primary["timestamp"],
                                          "files": [primary, helper, readme, unrelated, traversal]}}
        for poc in (primary["original"], primary["url"]):
            with self.subTest(poc=poc):
                markup = self.render({"cve": "CVE-2026-1234", "desc": "Widget flaw", "poc": [poc]}, archives)
                self.assertIn("<title>CVE-2026-1234: 1 public PoC exploit. Widget flaw | PoC Index</title>", markup)
                self.assertIn(f'<details class="sources" style="--files:2" data-sources="{poc}"><summary', markup)
                for saved in (helper, readme):
                    self.assertIn(f'<a href="{saved["url"]}" target="_blank"', markup)
                self.assertEqual(markup.count(f'href="{primary["url"]}"'), 1)
                for saved in (unrelated, traversal):
                    self.assertNotIn(saved["url"], markup)

    def test_a_missing_archive_index_is_empty_and_a_malformed_one_stops_the_build(self) -> None:
        with tempfile.TemporaryDirectory() as directory, patch.object(build_pages, "DOCS", directory):
            self.assertEqual(build_pages.load_optional("archives.json"), {})
            index = Path(directory, "archives.json")
            records = {self.URL: {"url": self.SNAPSHOT, "timestamp": self.STAMP}}
            index.write_text(json.dumps(records), encoding="utf-8")
            self.assertEqual(build_pages.load_optional("archives.json"), records)
            index.write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "archives.json"):
                build_pages.load_optional("archives.json")


if __name__ == "__main__":
    unittest.main()
