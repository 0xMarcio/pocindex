"""The search index as build_search writes it: the finished rows, the words and where they stand, the pieces."""

from __future__ import annotations

import contextlib
import html
import re
import sys
import unittest
import zlib
from datetime import date
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_pages
import build_search
import build_site

TODAY = date(2026, 12, 22)
CVE = "CVE-2026-1234"


@contextlib.contextmanager
def site(*entries: dict, **facts):
    """The builder's data for some CVEs, each with what it lacks."""
    full = [{"cve": CVE, "desc": "Widget flaw", "poc": [], **entry} for entry in entries]
    data = {"CVE_list.json": full, **{f"{name}.json": facts.get(name, {}) for name in ("cve_metadata", "epss", "kev", "nuclei", "repo_meta", "archives")}}
    caches = (build_search.corpus, build_search.facts)
    with patch.object(build_pages, "load", side_effect=data.__getitem__), patch.object(build_pages, "load_optional", side_effect=data.__getitem__):
        for each in caches:
            each.cache_clear()
        try:
            yield
        finally:
            for each in caches:
                each.cache_clear()


def result(entry: dict, rest: list[int] | None = None, **facts) -> str:
    with site(entry, **facts):
        return build_search.result(0, rest, TODAY)


def rows(entry: dict, **facts) -> list[dict]:
    """Every exploit of a CVE as its result names it, in order."""
    with site(entry, **facts):
        listed = build_search.link_rows(0, TODAY)
    found = []
    for row in listed:
        link = re.search(r'<a href="([^"]*)"[^>]* rel="([^"]*)">(.*?)</a>', row)
        tag = re.search(r'<span class="poc-tag" title="([^"]*)">([^<]*)</span>', row)
        cells = re.search(r'<span class="poc-stars">(.*?)</span><span class="poc-age" title="Last push ([^"]*)">([^<]*)</span></div>\Z', row)
        found.append({"href": html.unescape(link[1]), "rel": link[2], "name": html.unescape(re.sub(r"<[^>]+>", "", link[3])),
                      "folder": html.unescape("".join(re.findall(r'<span class="poc-folder">([^<]*)</span>', link[3]))),
                      "tag": tag[2] if tag else "", "hint": tag[1] if tag else "",
                      "stars": re.sub(r"<[^>]+>", "", cells[1]) if cells else None, "age": cells[3] if cells else None,
                      "archive": re.search(r'<div class="poc-archive">(.*?)</div>(?=<span class="poc-stars|</div>\Z)', row)[1]})
    return found


class ResultRowTests(unittest.TestCase):
    def test_stars_and_ages_say_what_is_known_of_the_repository(self) -> None:
        links = [f"https://github.com/owner/{name}" for name in ("starred", "PoC", "PoC/blob/main/run.py", "missing")]
        found = {row["href"]: row for row in rows({"poc": links, "edb": ["https://www.exploit-db.com/exploits/1"]},
                                                  repo_meta={"owner/starred": [1250, "2026-12-21"], "owner/poc": [0, "2026-12-22"]})}
        self.assertEqual([(found[url]["stars"], found[url]["age"]) for url in links], [("1.3k ★", "1d"), ("", "today"), ("", "today"), (None, None)])
        self.assertIsNone(found["https://www.exploit-db.com/exploits/1"]["stars"])
        ages = {"2026-12-09": "13d", "2026-12-08": "2w", "2026-10-24": "8w", "2026-10-23": "2mo", "2026-10-08": "3mo", "2024-12-23": "24mo", "2024-12-22": "2y", "": "", "unknown": ""}
        self.assertEqual({day: build_search.short_age(day, TODAY) for day in ages}, ages)

    def test_exploits_go_by_stars_whatever_they_are_called(self) -> None:
        named, alias, unknown = "https://github.com/owner/CVE-2026-1234", "https://github.com/other/PrintNightmare", "https://github.com/owner/unknown"
        found = rows({"poc": [unknown, named, alias]}, repo_meta={"owner/cve-2026-1234": [0, "2026-10-21"], "other/printnightmare": [177, "2021-06-29"]})
        self.assertEqual([row["href"] for row in found], [alias, named, unknown])
        equal = [f"https://github.com/owner/{name}" for name in ("poc_1", "poc1", "poc-1")]
        self.assertEqual([row["href"] for row in rows({"poc": equal})], sorted(equal))

    def test_a_result_shows_five_exploits_and_knows_where_the_rest_is(self) -> None:
        links = [f"https://github.com/owner/poc-{at}" for at in range(7)]
        markup = result({"poc": links}, [4096, 77])
        self.assertEqual(markup.count('<div class="poc-row">'), 5)
        self.assertIn('<button type="button" class="more" data-rest="4096-77">Show all 7</button>', markup)
        with site({"poc": links}):
            rest = zlib.decompress(build_search.rest_piece(0, TODAY), -15).decode()
        self.assertEqual(re.findall(r'<a href="(https://github\.com/[^"]*)"', rest), links[5:])
        self.assertNotIn("data-rest", result({"poc": links[:5]}))

    def test_a_source_is_told_by_its_exact_repository_and_only_what_the_index_collects_is_vouched_for(self) -> None:
        template = "nuclei-templates/blob/main/http/cves/2026/CVE-2026-1234.yaml"
        module = "rapid7/metasploit-framework/master/modules/exploits/linux/http/widget.rb"
        for url, curated, rel, tag, name in (
            (f"https://github.com/projectdiscovery/{template}", True, "noopener", "Nuclei", "CVE-2026-1234.yaml"),
            (f"https://github.com/projectdiscovery/{template}", False, "nofollow noopener", "Nuclei", "CVE-2026-1234.yaml"),
            (f"https://github.com/someone/{template}", False, "nofollow noopener", "", "someone/nuclei-templates/http/cves/2026/CVE-2026-1234.yaml"),
            (f"https://github.com/someone/{template}", True, "noopener", "someone", "http/cves/2026/CVE-2026-1234.yaml"),
            (f"https://raw.githubusercontent.com/{module}", False, "nofollow noopener", "Metasploit", "exploits/linux/http/widget"),
            (f"https://github.com/someone/mirror/blob/main/{module}", False, "nofollow noopener", "", f"someone/mirror/{module}"),
            ("https://www.exploit-db.com/exploits/50592", True, "noopener", "Exploit-DB", "EDB-50592"),
            ("https://example.org/exploit-db.com/exploits/50592", False, "nofollow noopener", "", "example.org/exploit-db.com/exploits/50592"),
            ("https://github.com/projectdiscovery/nuclei-templates/issues/37", False, "nofollow noopener", "", "projectdiscovery/nuclei-templates/issues/37"),
            ("https://github.com/vulhub/vulhub/tree/master/log4j/CVE-2021-44228", True, "noopener", "Vulhub", "log4j/CVE-2021-44228"),
            ("https://github.com/google/security-research/tree/master/pocs/linux/x_cos", True, "noopener", "Google", "linux/x_cos"),
            ("https://github.com/advisories/GHSA-7f33-f4f5-xwgw/", False, "nofollow noopener", "GHSA", "GHSA-7f33-f4f5-xwgw"),
            ("https://github.com/GHSA-tools/demo.git", False, "nofollow noopener", "", "GHSA-tools/demo"),
            # An escape that does not decode is shown as written.
            ("https://github.com/Zan8in/afrog/blob/main/demo%FF.yaml", False, "nofollow noopener", "afrog", "demo%FF.yaml"),
        ):
            with self.subTest(url=url, curated=curated):
                row, = rows({"collections" if curated else "poc": [url]})
                self.assertEqual((row["rel"], row["tag"], row["name"]), (rel, tag, name))

    def test_a_file_keeps_its_folder_where_that_tells_it_from_another(self) -> None:
        base = "https://github.com/tzwlhack/Vulnerability/blob/main/"
        found = {row["href"]: (row["folder"], row["name"], row["hint"]) for row in rows({"collections": [base + "a/poc.md", base + "b/poc.md", base + "c/other.md"]})}
        self.assertEqual(found, {base + "a/poc.md": ("", "a/poc.md", "tzwlhack/Vulnerability"), base + "b/poc.md": ("", "b/poc.md", "tzwlhack/Vulnerability"),
                                 base + "c/other.md": ("", "other.md", "tzwlhack/Vulnerability")})
        modules = "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/"
        self.assertEqual([row["folder"] for row in rows({"msf": [modules + "linux/a.rb"]})], ["exploits/linux/"])
        self.assertEqual([row["folder"] for row in rows({"msf": [modules + "linux/a.rb", modules + "multi/a.rb"]})], ["", ""])
        pins = [f"https://github.com/owner/repo/blob/{'a' * 40}/scripts/{name}.py" for name in ("first", "second")]
        self.assertEqual([(row["name"], row["tag"]) for row in rows({"poc": pins})], [("owner/repo/scripts/first.py", ""), ("owner/repo/scripts/second.py", "")])

    def test_exploits_and_references_are_counted_once_however_they_are_written(self) -> None:
        listed, original = "https://www.exploit-db.com/exploits/20605", "http://example.org/poc.html"
        snapshot = f"https://web.archive.org/web/20261021100000/{original}"
        found = rows({"edb": [listed], "poc": ["http://www.exploit-db.com/exploits/20605/", original, "https://www.example.org/poc.html"]})
        self.assertEqual(sorted(row["href"] for row in found), [original, listed])
        for exploit, references, count in (
            (original, [listed, "http://exploit-db.com/exploits/20605/"], 1), (original, [original, "https://www.example.org/poc.html"], 0),
            (original, [snapshot], 1), (snapshot, [original, snapshot], 0), (original, [], 0),
            ("https://github.com/owner/poc", ["https://github.com/Owner/PoC#readme", "https://github.com/owner/poc/issues/7"], 1),
        ):
            with self.subTest(exploit=exploit, references=references):
                markup = result({"poc": [exploit]}, cve_metadata={CVE: {"advisories": [[url, []] for url in references]}})
                shown = re.search(r"data-references>([^<]*)</button>", markup)
                self.assertEqual(shown[1] if shown else "", f"{count} reference{'' if count == 1 else 's'}" if count else "")

    def test_numbers_are_rounded_half_up_and_never_to_a_certainty(self) -> None:
        for scores, shown, rank in (([0.99999, 1], "99%", "99th"), ([0.9431, 0.99], "94%", "99th"), ([0.0012, 0.12], "0.1%", "12th"),
                                    ([0.0025, 0.125], "0.3%", "13th"), ([0.125, 0.945], "13%", "95th"), ([0.0, 0.01], "0.0%", "1st")):
            with self.subTest(scores=scores):
                self.assertIn(f'<span title="{rank} percentile">EPSS {shown}</span>', result({"poc": ["https://example.org/x"]}, epss={CVE: scores}))
        for score, shown in ((8.25, "8.3"), (9.0, "9.0"), (0.0, "0.0")):
            markup = result({"poc": ["https://example.org/x"]}, cve_metadata={CVE: {"cvss": [["3.1", score, "HIGH", 'AV:N"']]}})
            self.assertIn(f'<span class="score{" is-high" if score >= 9 else ""}" title="AV:N&quot;">{shown} High</span>', markup)
        self.assertIn('<span class="score">Low</span>', result({"poc": ["https://example.org/x"]}, nuclei={CVE: {"severity": "low"}}))
        self.assertNotIn("score", result({"poc": ["https://example.org/x"]}))

    def test_a_row_tells_what_is_known_of_the_cve(self) -> None:
        entry = {"poc": ["https://example.org/x"], "title": "Exchange Server Flaw", "published": "2026-01-02"}
        for text, shown in (("Exchange Server Flaw.", 0), ("Exchange Server  Flaw\n", 0), ("", 0), ("Exchange Server Flaw in OWA.", 1)):
            markup = result({**entry, "desc": text})
            self.assertEqual([markup.count('class="result-desc"'), markup.count("data-full")], [shown, shown] if text else [0, 0], text)
            self.assertIn('<p class="result-title">Exchange Server Flaw</p>', markup)
        self.assertNotRegex(result({"desc": "", "poc": ["https://example.org/x"]}), "result-desc|result-title")
        self.assertIn("<span>Published 2026-01-02</span>", result(entry))
        self.assertIn("<span>PoC observed 2026-03-04</span>", result({"poc": ["https://example.org/x"], "poc_observed": "2026-03-04"}))
        for flag, shown in ((0, "Exploited"), (1, "Exploited, ransomware")):
            self.assertIn(f'<span class="kev" title="Added to CISA KEV 2026-02-03">{shown}</span>', result(entry, kev={CVE: ["2026-02-03", flag]}))

    def test_nothing_in_a_record_becomes_markup(self) -> None:
        bad = '"><script>alert(1)</script>'
        markup = result({"title": bad, "desc": f"{bad} text", "poc": [f"https://example.org/?{bad}", f"https://github.com/owner/repo/blob/main/{bad}.py"],
                         "published": bad}, repo_meta={"owner/repo": [1, bad]}, kev={CVE: [bad, 0]})
        self.assertNotIn("<script", markup)
        self.assertNotIn('""', markup)
        self.assertEqual(markup.count("&lt;script&gt;alert(1)&lt;/script&gt;") > 5, True)

    def test_archive_links_are_those_of_the_cve_page(self) -> None:
        url, other = "https://github.com/owner/poc", "https://www.exploit-db.com/exploits/50592"
        archives = {url: {"url": f"https://web.archive.org/web/20251021093000/{url}", "timestamp": "20251021093000"}}
        found = {row["href"]: row["archive"] for row in rows({"poc": [url], "edb": [other]}, archives=archives)}
        self.assertEqual(found, {url: build_pages.archive_link(url, "owner/poc", archives, CVE), other: build_pages.archive_link(other, "EDB-50592", archives, CVE)})
        self.assertIn("is-snapshot", found[url])
        fallback, = rows({"poc": [archives[url]["url"]]}, repo_meta={"owner/poc": [7, "2026-12-21"]})
        self.assertEqual((fallback["name"], fallback["stars"]), ("owner/poc", "7 ★"))
        self.assertIn("is-archived", fallback["archive"])


class IndexTests(unittest.TestCase):
    def test_the_first_cve_is_the_one_to_show_first(self) -> None:
        def entry(number: int, links: int = 1) -> dict:
            return {"cve": f"CVE-2026-{number}", "poc": [f"https://example.org/{number}/{at}" for at in range(links)]}
        entries = [entry(1000), entry(1001), entry(1002, 2), entry(1003), {**entry(1004), "cve": "CVE-2025-9999"}, entry(1005, 5), entry(1006, 4)]
        with site(*entries, kev={"CVE-2026-1003": ["2026-01-01", 0]}, epss={"CVE-2026-1000": [.02, .5], "CVE-2026-1001": [.024, .5]}):
            self.assertEqual([entry["cve"] for entry, _, _ in build_search.corpus()],
                             ["CVE-2026-1003", "CVE-2026-1005", "CVE-2026-1006", "CVE-2026-1002", "CVE-2026-1001", "CVE-2026-1000", "CVE-2025-9999"])

    def test_words_and_joined_names(self) -> None:
        self.assertEqual(build_search.words_of("the log-4j 2.4.49 in c++ and .net"),
                         {"the", "log", "4j", "log4j~", "2", "4", "49", "2449~", "449~", "in", "c", "c++", "and", "net", ".net"})
        self.assertEqual(build_search.words_of("a.b. c--d e_f-g İ i̇x"), {"a", "b", "ab~", "c", "d", "cd~", "e", "f", "g", "efg~", "fg~", "i", "x"})
        self.assertEqual(build_search.names_in("https://github.com/Owner/PoC.git", False), ["poc"])
        self.assertEqual(build_search.names_in("https://github.com/o/r/blob/main/dir/Run.py?x#y", False), ["r", "run.py"])
        self.assertEqual(build_search.names_in("https://github.com/o/r/blob/main/dir/Run.py", True), ["run.py"])
        self.assertEqual(build_search.names_in("https://example.org/a/b", False), [])

    def test_where_a_word_stands(self) -> None:
        text = f"lead {'x ' * 37}edge {'y ' * 107}late early"
        self.assertEqual((text.index("edge"), text.index("late")), (79, 298))
        with site({"title": "About", "vendor": ["Maker"], "desc": text, "poc": ["https://github.com/owner/named/blob/main/file.py", "https://github.com/owner/other"]}):
            words, several = build_search.word_index()
        spot = {word: words[word][0] & 255 for word in ("about", "maker", "lead", "edge", "late", "early", "named", "file", "owner", "1234", "cve20261234~")}
        b = build_search
        self.assertEqual(spot, {"about": b.TITLE, "maker": b.TITLE, "lead": b.LEAD | b.LATE, "edge": b.LEAD | b.LATE, "late": b.EARLY | b.LATE, "early": b.LATE,
                                "named": b.NAME | b.LINK | b.SEVERAL, "file": b.NAME | b.LINK | b.SEVERAL, "owner": b.LINK | b.SEVERAL, "1234": b.ID, "cve20261234~": b.ID})
        # All of two links, or the first of them.
        self.assertEqual((several["owner", 0], several["named", 0]), (2, [0]))
        # Each part of a name from its own place on.
        text = f"{'x' * 75} foo-log-4j {'y' * 209} two.three"
        self.assertEqual((text.index("foo"), text.index("log"), text.index("two"), text.index("three")), (76, 80, 297, 301))
        with site({"desc": text}):
            words, _ = build_search.word_index()
        self.assertEqual([words[name][0] & 255 for name in ("foolog4j~", "log4j~", "twothree~")], [b.LEAD | b.LATE, b.EARLY | b.LATE, b.EARLY | b.LATE])

    def test_a_beginning_that_many_words_share_has_one_list(self) -> None:
        links = ["https://github.com/o/reach", "https://github.com/o/react"]
        entries = [{"cve": f"CVE-2026-{1000 + at}", "desc": f"re{at}x word", "poc": links if at == 3 else links[:1]} for at in range(30)]
        with site(*entries):
            words, several = build_search.word_index()
            plain = {key: list(rows) for key, rows in words.items()}
            with patch.object(build_search, "BLOCK", 60):
                made = build_search.merge_beginnings(words, several)
        self.assertIn("re", made)
        marks: dict[int, int] = {}
        for key, listed in plain.items():
            if key.startswith("re") and not key.endswith("~"):
                for row in listed:
                    marks[row >> 8] = marks.get(row >> 8, 0) | row & 255
        self.assertEqual(words["re*"], [number << 8 | mark for number, mark in sorted(marks.items())])
        both = next(number for number, mark in marks.items() if mark & build_search.SEVERAL)
        self.assertEqual(several["re*", both], [0, 1], "one link has the one word, the other link the other")

    def test_no_piece_crosses_the_end_of_a_file(self) -> None:
        with patch.object(build_search, "FILE", 10):
            store = build_search.Store()
            self.assertEqual(store.section([b"aaaa", b"bbbbbb", b"c", b"dddddddddd", b"ee"]), [0, [4, 6, 1, 10, 2]])
            self.assertEqual(bytes(store.data), b"aaaabbbbbbc" + bytes(9) + b"dddddddddd" + b"ee")
            self.assertEqual(store.add(b"f" * 9), [40, 9])
            with self.assertRaises(ValueError):
                store.add(b"g" * 11)

    def test_every_number_survives_its_packing(self) -> None:
        numbers = [0, 1, 127, 128, 16383, 16384, 70_000_000, 2 ** 31 - 1]
        packed, read, value, shift = build_search.varints(numbers), [], 0, 0
        for byte in packed:
            value |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                read.append(value)
                value = shift = 0
        self.assertEqual(read, numbers)

    def test_addresses_with_a_password_or_control_characters_are_no_links(self) -> None:
        kept = ["https://example.org/a b", "https://example.org/@user", "http://example.org:8080/x"]
        block = "\n".join(f"- {url}" for url in [*kept, "https://user:secret@example.org/x", "https://user@example.org/", "https://example.org/a\x07b", "https://example.org/a\u009fb"])
        self.assertEqual(build_site.collect_links(block), kept)


if __name__ == "__main__":
    unittest.main()
