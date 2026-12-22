#!/usr/bin/env python3
"""Render the PoC Index hero banner and social card as self-contained SVG.

Both cards are plain SVG with no external font, image or stylesheet reference:
GitHub proxies README images through camo, which fetches the file on its own and
would drop anything it has to resolve afterwards.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir))
BUILD_SITE = os.path.join(ROOT, "scripts", "build_site.py")
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from brand import BRAND, host

HERO = os.path.join(ROOT, "docs", "hero.svg")
SOCIAL = os.path.join(ROOT, "docs", "social-card.svg")
STATS = os.path.join(ROOT, "docs", "stats.json")
KEV_PILL = os.path.join(ROOT, "docs", "kev.svg")
SEARCH = os.path.join(ROOT, "docs", "search.svg")

GLYPHS = os.path.join(ROOT, ".github", "glyphs.json")

# The dark palette of docs/style.css.
PAPER = "#1a1a1a"
INK = "#efefec"
SOFT = "#b3b3ad"
MARK = "#ffe34f"
EXPLOITED = "#ff7d69"


def corpus_counts() -> dict:
    """Count the index the same way the site build does.

    The banner and the site header have to agree, so this reuses build_site's
    own parser instead of a second guess at what counts as a PoC. Roughly
    fifteen seconds over the whole corpus.
    """
    spec = importlib.util.spec_from_file_location("build_site", BUILD_SITE)
    build_site = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build_site)
    entries, total = build_site.build_cve_list(build_site.load_blacklist())
    if not total:
        raise ValueError("Cannot render banner from an empty CVE corpus")
    return {
        "total_cves": total,
        "with_pocs": len(entries),
        "kev": len(build_site.build_kev(entries)),
    }


def group(value: int) -> str:
    return f"{value:,}"


def line(x: float, y: float, size: float, text: str, colour: str, weight: int = 650) -> tuple[str, float]:
    """One line of text as shapes, and where it ends. See make_glyphs.py."""
    with open(GLYPHS, encoding="utf-8") as handle:
        glyphs = json.load(handle)[str(weight)]
    tracking = -22 if weight > 400 and size > 30 else 0
    at, shapes = 0, []
    for char in text:
        advance, outline = glyphs[char]
        if outline:
            shapes.append(f'<path transform="translate({at})" d="{outline}"/>')
        at += advance + tracking
    scale = size / 1000
    return (f'<g fill="{colour}" transform="translate({x:g} {y:g}) scale({scale:g} {-scale:g})">{"".join(shapes)}</g>',
            x + (at - tracking) * scale)


def marked(x: float, y: float, size: float, text: str) -> tuple[str, float]:
    """A line under the site's highlighter."""
    shapes, end = line(x, y, size, text, PAPER)
    pad = size * .07
    return (f'<rect x="{x - pad:g}" y="{y - size * .92:g}" width="{end - x + 2 * pad:g}" height="{size * 1.2:g}" fill="{MARK}"/>'
            + shapes, end)


def card(width: int, height: int, label: str, *shapes: str) -> str:
    body = "\n".join(shapes)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
            f'role="img" aria-label="{label}">\n<rect width="{width}" height="{height}" fill="{PAPER}"/>\n{body}\n</svg>\n')


def hero(counts: dict) -> str:
    """1200x180 banner of the README."""
    found, end = line(48, 126, 54, f"{group(counts['with_pocs'])} CVEs with ", INK)
    return card(1200, 180, f"{BRAND}, {group(counts['with_pocs'])} CVEs with public exploits",
                line(48, 58, 24, BRAND, INK)[0], found, marked(end, 126, 54, "public exploits")[0],
                line(1152 - line(0, 0, 22, f"{group(counts['kev'])} exploited", INK, 400)[1], 126, 22,
                     f"{group(counts['kev'])} exploited", EXPLOITED, 400)[0])


def social(counts: dict) -> str:
    """1280x640 card for the repository social preview and the site og:image."""
    start, end = line(80, 402, 118, "with ", INK)
    site = line(0, 0, 32, host(), INK, 400)[1]
    return card(1280, 640, BRAND,
                line(80, 116, 40, BRAND, INK)[0],
                line(80, 264, 118, f"{group(counts['with_pocs'])} CVEs", INK)[0], start,
                marked(end, 402, 118, "public exploits")[0],
                line(80, 560, 32, f"{group(counts['kev'])} exploited in the wild", EXPLOITED, 400)[0],
                line(1200 - site, 560, 32, host(), SOFT, 400)[0])


def kev_pill() -> str:
    """The KEV marker the README table puts beside a row.

    Every flagged row points at this one file, so GitHub's image proxy fetches
    it once and the table stays cheap however many rows carry it.
    """
    word = line(5, 11.7, 10.5, "KEV", "#fff")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{word[1] + 5:.1f}" height="16" viewBox="0 0 {word[1] + 5:.1f} 16" '
            f'role="img" aria-label="CISA known exploited"><rect width="100%" height="16" rx="2" fill="#c1230a"/>{word[0]}</svg>\n')


def search() -> str:
    """The README's way to the site's search. getTrending.py links a pinned revision of it."""
    return card(1200, 92, f"Search {BRAND}", f'<rect x="48" y="26" width="2.5" height="38" fill="{MARK}"/>',
                line(58, 57, 34, "Search CVE, vendor, product or keyword", "#91918b")[0],
                f'<rect x="48" y="74" width="1104" height="2" fill="{INK}"/>')


def render(counts: dict) -> None:
    """Draw both cards and leave the figures behind for the README build."""
    for path, markup in ((HERO, hero(counts)), (SOCIAL, social(counts)), (KEV_PILL, kev_pill()), (SEARCH, search())):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(markup)
    # No timestamp: this file should only change when the figures do, so the
    # README build can read the same numbers the banner is drawn from.
    with open(STATS, "w", encoding="utf-8") as handle:
        json.dump(counts, handle, indent=1, sort_keys=True)
        handle.write("\n")


def main() -> int:
    counts = corpus_counts()
    render(counts)
    print(f"Wrote {HERO}, {SOCIAL} and {STATS}: {group(counts['total_cves'])} CVEs, "
          f"{group(counts['with_pocs'])} with PoCs, {group(counts['kev'])} known exploited")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
