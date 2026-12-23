"""Tell Bing, Yandex, Seznam and the other IndexNow search engines what changed on the site.

Google does not take part; it reads the sitemaps."""

from __future__ import annotations

import json
import sys
from http.client import HTTPException
from pathlib import Path
from urllib import request

from brand import INDEXNOW_KEY, SITE, host


def main(path: str) -> int:
    pages = Path(path).read_text(encoding="utf-8").split()
    if not pages:
        print("Nothing changed")
        return 0
    body = {"host": host(), "key": INDEXNOW_KEY, "keyLocation": f"{SITE}/{INDEXNOW_KEY}.txt",
            "urlList": [f"{SITE}/{page}" for page in pages]}
    try:
        with request.urlopen(request.Request(
                "https://api.indexnow.org/indexnow", data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json; charset=utf-8"}), timeout=60) as response:
            print(f"{len(pages):,} pages announced ({response.status})")
    except (OSError, HTTPException) as problem:
        # The next build announces only its own changes; the sitemaps have these too.
        print(f"::warning::{len(pages):,} pages not announced: {problem}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
