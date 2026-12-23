"""Build a small site for tests/test_search.js: its pages, its homepage and its search index.

Reads {"out": folder, "docs": {file name: content}, "file": bytes to a file of the index} from stdin.
"""

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_pages
import build_search

asked = json.load(sys.stdin)
out = Path(asked["out"])
for name in ("style.css", "logic.js", "page.js", "favicon.ico"):
    (out / name).write_bytes((Path(build_pages.DOCS) / name).read_bytes())
for name, content in asked["docs"].items():
    (out / name).write_text(json.dumps(content), encoding="utf-8")
build_pages.DOCS, build_pages.CHANGED, build_search.OUT = str(out), str(out / "changed_pages.txt"), str(out / "search")
build_pages.previous_page_state = dict
build_search.FILE = asked.get("file") or build_search.FILE
# As many processes would take longer to start than this to build.
build_search.ProcessPoolExecutor = ThreadPoolExecutor
build_pages.main()
build_search.main()
