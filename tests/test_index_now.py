"""Announcing changed pages: what is sent, and that no answer can fail a build."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from http.client import IncompleteRead
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_seo
import index_now
from brand import INDEXNOW_KEY


class IndexNowTests(unittest.TestCase):
    def announce(self, pages: str, answer=None):
        with tempfile.NamedTemporaryFile("w+") as file, redirect_stdout(io.StringIO()) as output, \
                patch.object(index_now.request, "urlopen", side_effect=answer,
                             return_value=MagicMock(**{"__enter__.return_value.status": 202})) as send:
            file.write(pages)
            file.flush()
            self.assertEqual(index_now.main(file.name), 0)
        return send, output.getvalue()

    def test_sends_the_address_of_every_page_with_the_key(self):
        send, output = self.announce("CVE-2026-1234\n2026\n")
        asked = send.call_args.args[0]
        self.assertEqual((asked.full_url, asked.get_method()), ("https://api.indexnow.org/indexnow", "POST"))
        self.assertEqual(json.loads(asked.data), {
            "host": "pocindex.io", "key": INDEXNOW_KEY, "keyLocation": f"https://pocindex.io/{INDEXNOW_KEY}.txt",
            "urlList": ["https://pocindex.io/CVE-2026-1234", "https://pocindex.io/2026"]})
        self.assertEqual(send.call_args.kwargs["timeout"], 60)
        self.assertIn("2 pages announced", output)

    def test_stays_silent_without_changes_and_survives_a_refusal(self):
        self.announce("")[0].assert_not_called()
        for problem in (HTTPError("url", 429, "Too Many Requests", {}, None), HTTPError("url", 403, "Forbidden", {}, None),
                        TimeoutError("no answer"), IncompleteRead(b"")):
            self.assertIn("::warning::1 pages not announced", self.announce("2026\n", problem)[1])

    def test_the_site_carries_the_key(self):
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            docs = Path(directory)
            (docs / "CVE_list.json").write_text("[]")
            with patch.multiple(build_seo, DOCS=directory, ROBOTS=str(docs / "robots.txt"), SITEMAP=str(docs / "sitemap.xml")):
                build_seo.main()
            self.assertEqual((docs / f"{INDEXNOW_KEY}.txt").read_text(), INDEXNOW_KEY)

    def test_the_job_cannot_fail_a_deployment(self):
        workflow = (ROOT / ".github/workflows/site.yml").read_text()
        job = workflow.split("\n  announce:\n", 1)[1]
        self.assertIn("    needs: [commit, deploy]\n", job)
        self.assertIn("    continue-on-error: true\n", job)
        self.assertIn("python3 scripts/index_now.py changed_pages.txt", job)
        upload = workflow.split("      - name: Upload the list of changed pages\n")[1].split("\n\n")[0]
        self.assertIn("continue-on-error: true\n", upload)
        self.assertIn("path: changed_pages.txt\n", upload)


if __name__ == "__main__":
    unittest.main()
