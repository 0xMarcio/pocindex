#!/usr/bin/env python3
"""Outline the site's typeface for the cards hero.py draws.

GitHub's image proxy and rsvg-convert load no web fonts, so the cards carry
their text as shapes. Run this only when the typeface changes. It needs
fonttools and brotli.
"""

import json
import string
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

HERE = Path(__file__).resolve().parent
FONT = HERE.parent / "docs" / "fonts" / "atkinson-hyperlegible-next.woff2"


def outlines(weight: int) -> dict:
    font = instantiateVariableFont(TTFont(FONT), {"wght": weight})
    shapes, names, scale = font.getGlyphSet(), font.getBestCmap(), 1000 / font["head"].unitsPerEm
    drawn = {}
    for char in string.ascii_letters + string.digits + " ,.-":
        pen = SVGPathPen(shapes, ntos=lambda value: str(round(value * scale)))
        shapes[names[ord(char)]].draw(pen)
        drawn[char] = [round(shapes[names[ord(char)]].width * scale), pen.getCommands()]
    return drawn


if __name__ == "__main__":
    weights = {str(weight): outlines(weight) for weight in (400, 650)}
    (HERE / "glyphs.json").write_text(json.dumps(weights, separators=(",", ":")) + "\n", encoding="utf-8")
