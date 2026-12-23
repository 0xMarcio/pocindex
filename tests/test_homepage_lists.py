"""The two lists of the homepage, as build_pages writes them, and their ages as
logic.js keeps them."""

from __future__ import annotations

import html
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_pages
import build_site

KERNELCTF = "https://github.com/google/security-research/tree/master/pocs/linux/kernelctf/CVE-2024-26642_"
SHARED = "https://github.com/owner/CVE-2026-21589"
# Published order. Sorting either list by stars or by date would change it.
LANDED = [
    {"cve": "CVE-2024-26642", "url": KERNELCTF + "mitigation", "name": "CVE-2024-26642_mitigation", "stars": 5000,
     "desc": "nf_tables", "title": "nf_tables", "cvss": 0.0, "released": "2026-10-06T23:30:00-02:00", "basis": "commit", "kev": False,
     "page": "/CVE-2024-26642", "landed": True, "source": "github.com", "artifact": True},
    {"cve": "CVE-2026-21589", "url": SHARED, "name": "CVE-2026-21589", "stars": 5,
     "desc": "Atlassian's <b>file read</b>", "title": "Atlassian's <b>file read</b>", "cvss": 9.8, "released": "2026-10-06T15:51:43Z", "basis": "commit", "kev": True,
     "page": "/CVE-2026-21589", "landed": True, "source": "github.com", "artifact": False},
    {"cve": "CVE-2021-44228", "url": "https://www.exploit-db.com/exploits/50592", "name": "50592", "stars": 4682,
     "desc": "log4j", "title": "log4j", "cvss": 10.0, "released": "2026-10-05", "basis": "source", "kev": True,
     "page": "/CVE-2021-44228", "landed": True, "source": "www.exploit-db.com", "artifact": True},
]
TRENDING = [
    {"cve": "CVE-2026-21589", "url": SHARED, "name": "CVE-2026-21589", "stars": 5, "desc": "Atlassian", "title": "Atlassian", "cvss": 9.8, "about": "Atlassian <file> read, proven",
     "pushed": "2026-10-06T15:51:43Z", "released": "2026-10-06T15:51:43Z", "basis": "commit", "score": 0.4,
     "trending": True, "kev": True, "page": "/CVE-2026-21589"},
    {"cve": "CVE-2026-24061", "url": "https://github.com/owner/CVE-2026-24061", "name": "CVE-2026-24061",
     "stars": 1250, "desc": "telnetd", "title": "telnetd", "cvss": None, "about": "", "pushed": "2026-10-03T16:24:22Z", "released": "2026-03-08T11:25:39Z",
     "basis": "commit", "score": 0.3, "trending": True, "kev": False, "page": "/CVE-2026-24061"},
    {"cve": "CVE-2026-99999", "url": "https://github.com/owner/unpublished/blob/main/run.py", "name": "unpublished", "stars": 40,
     "artifact": True, "desc": "", "pushed": None, "released": None, "basis": "unknown", "score": 0.2, "trending": True,
     "kev": False, "page": "/CVE-2026-99999"},
]
FEED = {"generated": "2026-10-07T09:00:00+00:00", "total_cves": 5, "with_pocs": 5,
        "items": TRENDING, "landed": LANDED, "ranking": "stars_weighted_by_artifact_release_age"}
NOW = datetime.fromisoformat(FEED["generated"])
INDEXED = [{"cve": cve, "poc": ["https://example.org/" + cve]} for cve in
           ("CVE-2024-26642", "CVE-2026-21589", "CVE-2021-44228", "CVE-2026-24061", "CVE-2026-99999")]
KEV = {cve: ["2026-10-07", 0] for cve in ("CVE-2026-21589", "CVE-2021-44228")}

AGES = r"""
const { script, stamps, now } = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const ago = new Function(`${/const amount = .*/.exec(script)[0]} ${/function ago\([^]*?\n}/.exec(script)[0]} return ago;`)();
process.stdout.write(JSON.stringify(stamps.map(stamp => ago(stamp, Date.parse(now)))));
"""


def aged(markup: str) -> list[str]:
    """What logic.js makes of each time in a page."""
    node = shutil.which("node")
    if node is None:
        raise unittest.SkipTest("node runs the page's script")
    payload = {"script": (ROOT / "docs" / "logic.js").read_text(encoding="utf-8"), "now": NOW.isoformat(),
               "stamps": re.findall(r'<time [^>]*datetime="([^"]*)"', markup)}
    done = subprocess.run([node, "-e", AGES], input=json.dumps(payload), capture_output=True, text=True, timeout=60)
    if done.returncode:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout)


def cells(markup: str) -> list[dict]:
    rows = []
    for row in re.findall(r'<div class="trend-row">(.*?)</div>', markup):
        cve, title = re.search(r'<(?:a|span) class="entry"[^>]*><b>([^<]*)</b><span>([^<]*)</span></(?:a|span)>', row).groups()
        score = re.search(r'<span class="score[^"]*">([^<]*)(<span class="kev">Exploited</span>)?</span>', row)
        href, name = re.search(r'<a class="trend-name" href="([^"]*)"[^>]*>([^<]*)</a>', row).groups()
        about = re.search(r'<span class="trend-about">([^<]*)</span>', row)
        stars = re.search(r'<span class="trend-stars">(.*?)</span><(?:span|time) class="trend-age"', row).group(1)
        rows.append({"cve": cve, "title": html.unescape(title), "score": score[1], "kev": bool(score[2]),
                     "href": html.unescape(href), "name": html.unescape(name),
                     "about": html.unescape(about[1]) if about else "", "stars": re.sub(r"<[^>]+>", "", stars),
                     "date": re.search(r'<(?:span|time) class="trend-age"[^>]*>([^<]*)</(?:span|time)>', row).group(1)})
    return rows


class HomepageListTests(unittest.TestCase):
    LANDED = build_pages.trend_rows(LANDED, True, NOW)
    TRENDING = build_pages.trend_rows(TRENDING, False, NOW)

    def test_both_lists_are_on_the_page_and_the_first_one_shows(self) -> None:
        page = build_pages.homepage(INDEXED, {}, FEED, NOW)
        for name, rows, column, shown in (("landed", self.LANDED, "Released", ""), ("trending", self.TRENDING, "Updated", " hidden")):
            with self.subTest(list=name):
                part = re.search(rf'<div data-rows-of="{name}" data-fresh="{name}"{shown}>(.*?)\n</div>\n(?=<div data-rows-of|</section>)', page, re.S)[1]
                self.assertIn(f"<div data-trend-rows>{rows}</div>", part)
                self.assertRegex(part, rf"<span title=\"[^\"]+\">{column}</span></div>")
                self.assertIn(f'<button type="button" data-list="{name}" aria-pressed="{"false" if shown else "true"}">', page)

    def test_the_page_says_when_its_data_is_from(self) -> None:
        feed = {**FEED, "generated": "2026-10-07T01:15:00.123456+02:00"}
        for more, words in (({}, "index built <time datetime=\"2026-10-06T23:15:00+00:00\">2026-10-06 23:15 UTC</time>"),
                            ({"refreshed": "2026-10-06T22:00:00.654321Z"}, "index refreshed <time datetime=\"2026-10-06T22:00:00+00:00\">2026-10-06 22:00 UTC</time>")):
            page = build_pages.homepage(INDEXED, KEV, {**feed, **more}, NOW)
            footer = re.search(r"<span class=\"aside\" data-refreshed[^>]*>.*?</span>", page)[0]
            self.assertIn(words, footer)
            # The build as the search index names it, letter by letter.
            self.assertIn('data-built="2026-10-07T01:15:00.123456+02:00"', footer)
        self.assertEqual(aged(footer), ["11 hours ago"])
        self.assertIn('<nav class="years" data-fresh="years"', page)
        self.assertIn('<a href="/2026">2026 <span>3</span></a>', page)

    def test_what_a_newer_build_replaces_is_on_the_page_once(self) -> None:
        page = build_pages.homepage(INDEXED, KEV, FEED, NOW)
        self.assertEqual(sorted(re.findall(r'data-fresh="([^"]*)"', page)), ["count", "exploited", "landed", "refreshed", "trending", "years"])
        # Without its script the page must not wait for it.
        self.assertRegex(page, r'<script src="/logic\.js\?v=[0-9a-f]{16}" defer onerror="delete document\.documentElement\.dataset\.waiting"></script>')

    def test_refresh_timestamp_and_file_digests_validate_at_publication(self) -> None:
        generated = datetime.fromisoformat("2026-10-07T09:00:00.123456+00:00")
        self.assertEqual(build_site.validated_refresh_time("2026-10-07T11:00:00.123456+02:00", generated),
                         generated.isoformat())
        for value in ("2026-10-07T09:00:00.123457+00:00", "2026-10-07", "2026-02-30T09:00:00Z"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                build_site.validated_refresh_time(value, generated)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "CVE_list.json"
            path.write_bytes(b'{"a":1}')
            before = build_site.output_digests([path])[path.name]
            path.write_bytes(b'{"a":2}')
            after = build_site.output_digests([path])[path.name]
        self.assertNotEqual(before, after)
        self.assertEqual(before, hashlib.sha256(b'{"a":1}').hexdigest())

    def test_out_of_range_template_score_cannot_be_published(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nuclei.json"
            path.write_text('{"CVE-2026-1234":{"severity":"HIGH","cvss":11}}')
            with patch.object(build_site, "NUCLEI_INPUT", path), self.assertRaisesRegex(ValueError, "Invalid Nuclei score"):
                build_site.build_nuclei([{"cve": "CVE-2026-1234"}])

    def test_each_list_keeps_its_published_order_and_may_share_a_poc(self) -> None:
        landed, trending = cells(self.LANDED), cells(self.TRENDING)
        self.assertEqual([row["href"] for row in landed], [item["url"] for item in LANDED])
        self.assertEqual([row["href"] for row in trending], [item["url"] for item in TRENDING])
        self.assertIn(SHARED, [row["href"] for row in landed])
        self.assertIn(SHARED, [row["href"] for row in trending])

    def test_relative_dates_preserve_release_update_and_timestamp_precision(self) -> None:
        landed, trending = cells(self.LANDED), cells(self.TRENDING)
        self.assertEqual([row["date"] for row in landed], ["7 hours ago", "17 hours ago", "2 days ago"])
        self.assertEqual([row["date"] for row in trending], ["17 hours ago", "3 days ago", ""])
        self.assertIn('title="2026-10-07 01:30:00.000 UTC"', self.LANDED)
        self.assertIn('title="2026-10-05 UTC (time unavailable)"', self.LANDED)

    def test_relative_age_boundaries_match_in_browser_and_prerender(self) -> None:
        cases = [(None, ""), ("invalid", ""), ("2026-02-30", ""), ("2026-10-08T00:00:00Z", "just now"),
                 ("2026-10-07T08:59:01Z", "just now"), ("2026-10-07T08:59:00Z", "1 minute ago"),
                 ("2026-10-07T08:01:00", "59 minutes ago"), ("2026-10-07T08:00:00Z", "1 hour ago"),
                 ("2026-10-07 08:00:00", "1 hour ago"),
                 ("2026-10-06T09:00:00Z", "1 day ago"), ("2026-10-07", "today"),
                 ("2026-10-06", "1 day ago")]
        items = [{**LANDED[0], "released": value} for value, _ in cases]
        markup = build_pages.trend_rows(items, True, NOW)
        self.assertEqual([row["date"] for row in cells(markup)], [label for _, label in cases])
        self.assertEqual(aged(markup), [label for _, label in cases if label])

    def test_rows_name_the_flaw_its_score_and_whose_exploit_it_is(self) -> None:
        landed, trending = cells(self.LANDED), cells(self.TRENDING)
        fields = ("cve", "title", "score", "kev", "name", "about", "stars")
        self.assertEqual([tuple(row[field] for field in fields) for row in landed], [
            # A zero is a score, and one file of a shared repository keeps its own name.
            ("CVE-2024-26642", "nf_tables", "0.0", False, "google/security-research", "CVE-2024-26642_mitigation", "5.0k ★"),
            ("CVE-2026-21589", "Atlassian's <b>file read</b>", "9.8", True, "owner/CVE-2026-21589", "", "5 ★"),
            # Stars belong to repositories; another site's exploit has none.
            ("CVE-2021-44228", "log4j", "10.0", True, "exploit-db.com/exploits/50592", "", "")])
        self.assertEqual([tuple(row[field] for field in fields) for row in trending], [
            ("CVE-2026-21589", "Atlassian", "9.8", True, "owner/CVE-2026-21589", "Atlassian <file> read, proven", "5 ★"),
            ("CVE-2026-24061", "telnetd", "", False, "owner/CVE-2026-24061", "", "1.3k ★"),
            # The repository's own name says nothing twice.
            ("CVE-2026-99999", "", "", False, "owner/unpublished", "", "40 ★")])
        self.assertIn("Atlassian&#x27;s &lt;b&gt;file read&lt;/b&gt;", self.LANDED)
        self.assertIn("Atlassian &lt;file&gt; read, proven", self.TRENDING)

    def test_only_scores_of_nine_and_up_stand_out(self) -> None:
        # Two templates carry a second decimal, and Python alone would print 8.25 as 8.2.
        items = [{**LANDED[0], "cvss": score} for score in (None, 0.0, 8.25, 8.35, 8.9, 9.0, 9.88, 10.0)]
        markup = build_pages.trend_rows(items, True, NOW)
        self.assertEqual(re.findall(r'<span class="score( is-high)?">([\d.]*)</span>', markup),
                         [("", ""), ("", "0.0"), ("", "8.3"), ("", "8.3"), ("", "8.9"), (" is-high", "9.0"),
                          (" is-high", "9.9"), (" is-high", "10.0")])

    def test_a_name_of_spaces_is_no_name(self) -> None:
        row = {**LANDED[0], "url": "https://example.org/%20", "name": "   ", "source": "example.org", "artifact": True, "stars": None}
        self.assertEqual(cells(build_pages.trend_rows([row], True, NOW))[0]["name"], "example.org/%20")

    def test_an_archived_original_keeps_its_name_in_both_lists(self) -> None:
        url = "https://web.archive.org/web/20240101120000/https://github.com/owner/gone-poc"
        items = [{**LANDED[1], "url": url, "stars": 50}, {**LANDED[1], "url": "https://github.com/Owner/Repo.GIT", "stars": 7}]
        for landed in (True, False):
            with self.subTest(landed=landed):
                self.assertEqual([(row["href"], row["name"], row["stars"]) for row in cells(build_pages.trend_rows(items, landed, NOW))],
                                 [(url, "owner/gone-poc", "50 ★"), ("https://github.com/Owner/Repo.GIT", "Owner/Repo", "7 ★")])

    def test_an_empty_list_says_so(self) -> None:
        for landed, message in ((True, "No recent releases."), (False, "No trending entries.")):
            self.assertEqual(build_pages.trend_rows([], landed), f'<div class="empty">{message}</div>')
        self.assertIn("This list is unavailable", build_pages.homepage(INDEXED, {}, {**FEED, "landed": None}, NOW))


if __name__ == "__main__":
    unittest.main()
