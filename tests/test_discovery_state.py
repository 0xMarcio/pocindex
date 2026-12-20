from __future__ import annotations

import argparse
import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from threading import Barrier
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import update_cves
import build_site


class DiscoveryStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name, path in {
            "CVES": self.root / "cves", "INDEX": self.root / "index", "STATE_FILE": self.root / "delta.json",
            "DISCOVERY_STATE_FILE": self.root / "discovery.json",
            "RECORD_STATE_FILE": self.root / "records.json", "DATES_FILE": self.root / "dates.json",
            "GITHUB_LIST": self.root / "index" / "github.txt",
            "REFERENCE_LIST": self.root / "index" / "references.txt",
            "VERIFIED_REFERENCE_LIST": self.root / "index" / "reference_pocs.txt",
        }.items():
            self.stack.enter_context(patch.object(update_cves, name, path, create=True))

    def main(self, **options):
        description_discovery = options.pop("description_discovery", None)
        args = dict(backfill_dir=None, year=None, lookback_days=3, years=2, all_years=False,
                    cve=[], skip_github=False, skip_cvelist=True, dry_run=False,
                    cvelist_dir=None, refresh_headers=False)
        args.update(options)
        self.stack.enter_context(patch.object(update_cves, "parse_args", return_value=argparse.Namespace(**args)))
        for name, value in {"reconcile_inventory": (0, 0), "append_inventory": 0,
                            "refresh_record_headers": 0, "record_dates": 0}.items():
            self.stack.enter_context(patch.object(update_cves, name, return_value=value))
        if description_discovery is not False:
            def complete_description(_token, **kwargs):
                kwargs["completed_description"].append(kwargs["description_window_end"])
                return {}
            self.stack.enter_context(patch.object(update_cves, "discover_github_descriptions",
                                                  side_effect=description_discovery or complete_description))
        return update_cves.main()

    def test_backfill_does_not_advance_global_delta(self):
        update_cves.STATE_FILE.write_text('{"cvelist_fetch_time":"2026-09-01"}')
        with patch.object(update_cves, "load_backfill_records", return_value=({}, {}, {})), \
                patch.object(update_cves, "newest_delta_time", return_value="2026-10-06"):
            self.main(backfill_dir=self.root, year=2010, skip_cvelist=False, skip_github=True)
        self.assertEqual(json.loads(update_cves.STATE_FILE.read_text())["cvelist_fetch_time"], "2026-09-01")

    def test_filtered_run_does_not_advance_global_delta(self):
        with patch.object(update_cves, "load_incremental_records", return_value=({}, {}, "2026-10-06")):
            self.main(cve=["CVE-2026-1234"], skip_cvelist=False, skip_github=True)
        self.assertFalse(update_cves.STATE_FILE.exists())

    def test_outage_search_resumes_each_year_with_overlap(self):
        windows = []
        searched_ends = {}
        def search(client, terms, qualifier, start, end):
            windows.append((terms, qualifier, start, end))
            return []
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs("token", years=[2026, 2025], lookback_days=3,
                backfill=False, cve_filter=set(), window_end=date(2026, 10, 6),
                checkpoints={"2026": "2026-09-01", "2025": "2026-10-05"},
                searched_ends=searched_ends)
        self.assertEqual({start for terms, _, start, _ in windows if "2026" in terms},
                         {date(2026, 8, 29), date(2026, 10, 3)})
        self.assertEqual({start for terms, _, start, _ in windows if "2025" in terms}, {date(2026, 10, 2)})
        self.assertEqual(searched_ends, {2026: date(2026, 9, 8), 2025: date(2026, 10, 6)})
        self.assertEqual({(start, end) for terms, _, start, end in windows if "2026" in terms},
                         {(date(2026, 8, 29), date(2026, 9, 8)),
                          (date(2026, 10, 3), date(2026, 10, 6))})
        self.assertEqual({(start, end) for terms, _, start, end in windows if "2025" in terms},
                         {(date(2026, 10, 2), date(2026, 10, 6))})

    def test_rotating_year_selects_oldest_checkpoint_then_newest_tie(self):
        checkpoints = {str(year): "2026-11-07" for year in range(1999, 2025)}
        checkpoints["2025"] = "2026-10-01"
        self.assertEqual(update_cves.select_rotating_year(2026, 2, checkpoints), 2024)
        checkpoints["2024"] = "2026-12-08"
        self.assertEqual(update_cves.select_rotating_year(2026, 2, checkpoints), 2023)
        del checkpoints["2020"]
        self.assertEqual(update_cves.select_rotating_year(2026, 2, checkpoints), 2020)
        with self.assertRaisesRegex(ValueError, "No older CVE year"):
            update_cves.select_rotating_year(2026, 28, checkpoints)

    def test_rotating_year_scans_full_gap_and_saves_today(self):
        windows = []
        searched_ends = {}
        with patch.object(update_cves, "search_range", side_effect=lambda *args: windows.append(args[2:]) or []), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs("token", years=[2024], lookback_days=3,
                backfill=False, cve_filter=set(), window_end=date(2026, 12, 8),
                checkpoints={"2024": "2026-11-07"}, rotating_year=2024,
                searched_ends=searched_ends)
        self.assertEqual(windows, [("pushed", date(2026, 11, 4), date(2026, 12, 8))] * 5)
        self.assertEqual(searched_ends, {2024: date(2026, 12, 8)})

    def test_rotating_year_persists_only_after_completed_scan(self):
        now = datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
        current_year = now.year
        older = current_year - 2
        previous = "2026-11-07"
        original = {"years": {str(year): previous for year in range(1999, current_year + 1)},
                    "pending": {}}
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps(original))

        def complete(*args, **kwargs):
            self.assertEqual(kwargs["years"], [current_year, current_year - 1, older])
            self.assertEqual(kwargs["rotating_year"], older)
            kwargs["completed_years"].add(older)
            kwargs["searched_ends"][older] = kwargs["window_end"]
            kwargs["completed_created"].append(kwargs["created_window_end"])
            kwargs["completed_pushed"].append(kwargs["pushed_window_end"])
            kwargs["completed_readme"].append(kwargs["readme_window_end"])
            kwargs["completed_readme_current"].append(kwargs["readme_window_end"])
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=complete), \
                patch.object(update_cves, "datetime", wraps=datetime) as utc_clock:
            utc_clock.now.return_value = now
            self.assertEqual(self.main(rotate_older_year=True), 0)
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())["years"]
        self.assertEqual(saved[str(older)], now.date().isoformat())
        self.assertEqual(saved[str(current_year)], previous)
        self.assertEqual(saved[str(current_year - 1)], previous)

    def test_rotating_year_failure_does_not_complete_year(self):
        failures, completed = [], set()

        def search(client, terms, qualifier, start, end):
            if 'CVE-2024' in terms:
                raise RuntimeError('GitHub search failed')
            return []

        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs("token", years=[2026, 2025, 2024],
                lookback_days=3, backfill=False, cve_filter=set(),
                window_end=date(2026, 12, 8),
                checkpoints={"2026": "2026-12-07", "2025": "2026-12-07", "2024": "2026-11-07"},
                rotating_year=2024, failures=failures, completed_years=completed)
        self.assertEqual(completed, {2026, 2025})
        self.assertEqual(len(failures), len(update_cves.discovery_search_terms('CVE-2024')))

    def test_rotating_year_rejects_conflicting_modes(self):
        modes = ["--all-years", "--cve CVE-2026-1234", "--backfill-dir . --year 2024",
                 "--skip-github", "--pending-only", "--catch-up-dir .", "--bootstrap-delta",
                 "--refresh-headers", f"--years {datetime.now(timezone.utc).year - 1998}"]
        for mode in modes:
            with self.subTest(mode=mode), patch.object(sys, "argv", ["update_cves.py", "--rotate-older-year", *mode.split()]):
                error = io.StringIO()
                with patch("sys.stderr", error), self.assertRaises(SystemExit):
                    update_cves.parse_args()
                self.assertIn("error: --rotate-older-year", error.getvalue())

    def test_recent_search_failure_does_not_block_completed_backlog(self):
        failures, completed, searched_ends = [], set(), {}
        def search(client, terms, qualifier, start, end):
            if start == date(2026, 10, 5):
                raise RuntimeError("recent search failed")
            return []
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs("token", years=[2026], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=date(2026, 10, 6),
                checkpoints={"2026": "2026-09-01"}, failures=failures,
                completed_years=completed, searched_ends=searched_ends)
        self.assertEqual(completed, {2026})
        self.assertEqual(searched_ends, {2026: date(2026, 9, 8)})
        self.assertEqual(len(failures), len(update_cves.discovery_search_terms("CVE-2026")))

    def test_backfill_search_keeps_full_created_range(self):
        windows = []
        searched_ends = {}
        def search(client, terms, qualifier, start, end):
            windows.append((qualifier, start, end))
            return []
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs("token", years=[2024], lookback_days=3,
                backfill=True, cve_filter=set(), window_end=date(2026, 10, 6),
                searched_ends=searched_ends)
        self.assertEqual(set(windows), {("created", date(2008, 1, 1), date(2026, 10, 6))})
        self.assertEqual(searched_ends, {2024: date(2026, 10, 6)})

    def test_transient_metadata_failure_is_not_not_found(self):
        with patch.object(update_cves, "http_json", side_effect=TimeoutError("API unavailable")):
            with self.assertRaisesRegex(RuntimeError, "API unavailable"):
                update_cves.fetch_missing_records(["CVE-2026-1234"], {})

    def test_missing_record_uses_real_identifier_status(self):
        cve = "CVE-2026-104100"
        for status in ("RESERVED", "REJECTED"):
            with self.subTest(status=status), patch.object(update_cves, "http_json", side_effect=[
                None, {"cve_id": cve, "state": status},
            ]):
                records = {}
                created, unavailable = update_cves.ensure_cve_entries([cve], dry_run=False, records=records)
            self.assertEqual(records[cve]["cveMetadata"]["state"], status)
            path = update_cves.CVES / "2026" / f"{cve}.md"
            self.assertEqual(update_cves.markdown_record_status(path.read_text()), status)
            self.assertEqual(unavailable, {cve} if status == "REJECTED" else set())
            update_cves.RECORD_STATE_FILE.unlink()

    def test_unallocated_id_is_queued_without_page_and_retried_daily(self):
        cve = "CVE-2025-4162026"
        missing = HTTPError("url", 404, "not found", {}, io.BytesIO(b'{"error":"CVE_ID_NOT_FOUND"}'))
        with patch.object(update_cves, "http_json", side_effect=[None, missing]):
            created, unavailable = update_cves.ensure_cve_entries([cve], dry_run=False)
        self.assertEqual(created, set())
        self.assertEqual(unavailable, {cve})
        self.assertFalse((update_cves.CVES / "2025" / f"{cve}.md").exists())
        self.assertEqual(update_cves.load_record_state()[cve]["status"], "ABSENT")
        now = datetime(2026, 10, 21, 15, tzinfo=timezone.utc)
        self.assertFalse(update_cves.retry_record({"status": "ABSENT", "checked": "2026-10-21T12:00:00Z"}, now))
        self.assertTrue(update_cves.retry_record({"status": "ABSENT", "checked": "2026-10-20T12:00:00Z"}, now))

    def test_status_service_outage_still_publishes_source_links(self):
        cve = "CVE-2026-104100"
        with patch.object(update_cves, "http_json", side_effect=[None, TimeoutError("status outage")]):
            created, unavailable = update_cves.ensure_cve_entries([cve], dry_run=False)
        self.assertEqual(created, {cve})
        self.assertEqual(unavailable, set())

    def test_unfetched_provisional_metadata_is_due_immediately(self):
        cve = "CVE-2026-104100"
        update_cves.ensure_cve_entries([cve], dry_run=False, fetch_missing=False)
        self.assertTrue(update_cves.retry_record(update_cves.load_record_state()[cve], datetime.now(timezone.utc)))

    def test_invalid_zero_padded_identifiers_are_not_cves(self):
        self.assertFalse(update_cves.is_valid_cve("CVE-2026-01234"))
        self.assertTrue(update_cves.is_valid_cve("CVE-2026-0123"))

    def test_hourly_metadata_enrichment_imports_new_cna_poc_references(self):
        cve = "CVE-2026-104100"
        url = "https://github.com/researcher/widget-poc"
        record = {"cveMetadata": {"cveId": cve, "state": "PUBLISHED"}, "containers": {"cna": {
            "descriptions": [{"lang": "en", "value": "Official details"}],
            "references": [{"url": url, "tags": ["exploit"]}],
        }}}
        update_cves.ensure_cve_entries([cve], dry_run=False, fetch_missing=False)
        with patch.object(update_cves, "discover_github_pocs", return_value={}), \
                patch.object(update_cves, "reference_url_is_live", return_value=True), \
                patch.object(update_cves, "http_json", return_value=record):
            self.main()
        text = (update_cves.CVES / "2026" / f"{cve}.md").read_text()
        self.assertIn(url, update_cves.section_links(text, "#### Reference"))
        self.assertNotIn("### Description\n\n\n", text)

    def test_metadata_enrichment_does_not_restore_dead_delta_references(self):
        cve = "CVE-2026-104100"
        url = "https://github.com/researcher/removed-poc"
        record = {"cveMetadata": {"cveId": cve, "state": "PUBLISHED"}, "containers": {"cna": {
            "references": [{"url": url, "tags": ["exploit"]}],
        }}}
        with patch.object(update_cves, "load_incremental_records", return_value=({cve: record}, {cve: [url]}, "t")), \
                patch.object(update_cves, "reference_url_is_live", return_value=False) as check:
            self.main(skip_cvelist=False, skip_github=True)
        check.assert_called_once_with(url)
        self.assertFalse((update_cves.CVES / "2026" / f"{cve}.md").exists())

    def test_hourly_enrichment_checks_new_references_before_publication(self):
        cve = "CVE-2026-104100"
        url = "https://github.com/researcher/removed-poc"
        record = {"cveMetadata": {"cveId": cve, "state": "PUBLISHED"}, "containers": {"cna": {
            "references": [{"url": url, "tags": ["exploit"]}],
        }}}
        update_cves.ensure_cve_entries([cve], dry_run=False, fetch_missing=False)
        with patch.object(update_cves, "discover_github_pocs", return_value={}), \
                patch.object(update_cves, "reference_url_is_live", return_value=False), \
                patch.object(update_cves, "http_json", return_value=record):
            self.main()
        text = (update_cves.CVES / "2026" / f"{cve}.md").read_text()
        self.assertNotIn(url, update_cves.section_links(text, "#### Reference"))

    def test_not_found_and_rejected_records_are_not_transient_failures(self):
        cve = "CVE-2026-1234"
        for payload in [None, {"cveMetadata": {"cveId": cve, "state": "REJECTED"}}]:
            with self.subTest(payload=payload), patch.object(update_cves, "http_json", return_value=payload):
                records = {}
                update_cves.fetch_missing_records([cve], records)
                self.assertEqual(records, {cve: payload} if payload else {})

    def test_malformed_metadata_and_partial_search_fail(self):
        with patch.object(update_cves, "http_json", return_value={"message": "try again"}):
            with self.assertRaises(RuntimeError):
                update_cves.fetch_missing_records(["CVE-2026-1234"], {})
        payload = {"data": {"search": {"repositoryCount": 1, "nodes": []}, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "http_json", return_value=payload):
            with self.assertRaises(RuntimeError):
                update_cves.GitHubClient("token").search_page("query")

    def test_mid_pagination_rest_fallback_checks_rest_rows_independently(self):
        client = update_cves.GitHubClient("token")
        calls = []

        def page(query, cursor=None):
            calls.append(cursor)
            if len(calls) == 1:
                return {"repositoryCount": 2, "nodes": [{"nameWithOwner": "owner/graph-only"}],
                        "pageInfo": {"hasNextPage": True, "endCursor": "graph-next"}}
            client.rest_queries.add(query)
            return {"repositoryCount": 2, "nodes": [{"nameWithOwner": "owner/rest-only"}],
                    "pageInfo": {"hasNextPage": False, "endCursor": None}}

        client.search_page = page
        with self.assertRaises(update_cves.IncompleteSearch):
            list(update_cves.search_range_pages(client, "CVE- in:description", "pushed",
                                                date(2026, 12, 12), date(2026, 12, 13)))
        self.assertEqual(calls, [None, "graph-next"])

    def test_graphql_count_change_restarts_and_emits_only_complete_rest_rows(self):
        client = update_cves.GitHubClient("token")
        calls = []

        def page(query, cursor=None):
            calls.append(cursor)
            if len(calls) == 1:
                return {"repositoryCount": 2, "nodes": [{"nameWithOwner": "owner/stale"}],
                        "pageInfo": {"hasNextPage": True, "endCursor": "graph-next"}}
            if len(calls) == 2:
                return {"repositoryCount": 3, "nodes": [{"nameWithOwner": "owner/other"}],
                        "pageInfo": {"hasNextPage": False, "endCursor": None}}
            client.rest_queries.add(query)
            return {"repositoryCount": 2,
                    "nodes": [{"nameWithOwner": "owner/one"}, {"nameWithOwner": "owner/two"}],
                    "pageInfo": {"hasNextPage": False, "endCursor": None}}

        client.search_page = page
        rows = list(update_cves.search_range_pages(client, "CVE- in:description", "pushed",
                                                   date(2026, 12, 12), date(2026, 12, 13)))
        self.assertEqual([row["nameWithOwner"] for row in rows], ["owner/one", "owner/two"])
        self.assertEqual(calls, [None, "graph-next", None])

    def test_checkpoint_commits_after_ingestion_only(self):
        def complete(*args, **kwargs):
            kwargs["completed_years"].update(kwargs["years"])
            kwargs["searched_ends"].update({year: kwargs["window_end"] - timedelta(days=offset)
                                             for offset, year in enumerate(kwargs["years"])})
            kwargs["completed_created"].append(kwargs["created_window_end"])
            return {}
        with patch.object(update_cves, "discover_github_pocs", side_effect=complete) as discover:
            self.main()
        state = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertEqual(state["years"], {str(year): end.isoformat()
                                          for year, end in discover.call_args.kwargs["searched_ends"].items()})
        self.assertEqual(state["created"], discover.call_args.kwargs["created_window_end"].isoformat())

    def test_created_checkpoint_behind_current_window_fails_run(self):
        stale = datetime.now(timezone.utc) - timedelta(days=3)

        def partial(*args, **kwargs):
            kwargs["completed_created"].append(stale + timedelta(days=1))
            kwargs["completed_pushed"].append(kwargs["pushed_window_end"])
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=partial):
            self.assertEqual(self.main(), 1)
        state = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertEqual(state["created"], (stale + timedelta(days=1)).isoformat())

    def test_first_created_lane_failure_persists_retry_boundary(self):
        def partial(*args, **kwargs):
            kwargs["failures"].append("Created search incomplete")
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=partial):
            self.assertEqual(self.main(), 1)
        state = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertNotIn("created", state)
        retry_from = datetime.fromisoformat(state["created_retry_from"])
        self.assertIsNotNone(retry_from.tzinfo)
        self.assertLessEqual(retry_from, datetime.now(timezone.utc) - timedelta(hours=23))

        next_end = retry_from + timedelta(days=1, hours=1)
        calls = []
        def search(client, terms, qualifier, start, stop):
            if terms == "CVE- in:name":
                calls.append((start, stop))
            return []
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs("token", years=[], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=next_end.date(),
                include_created=True, created_window_end=next_end,
                created_checkpoint=state["created_retry_from"])
        self.assertLessEqual(calls[0][0], retry_from)
        self.assertGreaterEqual(calls[0][1], retry_from + timedelta(days=1))

    def test_first_pushed_lane_failure_persists_retry_boundary(self):
        def partial(*args, **kwargs):
            kwargs["failures"].append("Pushed search incomplete")
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=partial):
            self.assertEqual(self.main(), 1)
        state = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertNotIn("pushed", state)
        retry_from = datetime.fromisoformat(state["pushed_retry_from"])
        self.assertIsNotNone(retry_from.tzinfo)
        self.assertLessEqual(retry_from, datetime.now(timezone.utc) - timedelta(hours=23))

        next_end = retry_from + timedelta(days=1, hours=1)
        calls = []
        def search(client, terms, qualifier, start, stop):
            if terms == "CVE- in:name":
                calls.append((qualifier, start, stop))
            return []
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs("token", years=[], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=next_end.date(),
                include_pushed_names=True, pushed_window_end=next_end,
                pushed_checkpoint=state["pushed_retry_from"])
        self.assertEqual(calls[0][0], "pushed")
        self.assertLessEqual(calls[0][1], retry_from)
        self.assertGreaterEqual(calls[0][2], retry_from + timedelta(days=1))

    def test_pushed_candidate_cap_persists_progress_without_advancing_checkpoint(self):
        processed_key = "researcher/cve-2019-13358-poc|2026-12-13T06:00:00Z"
        expired = "researcher/cve-2019-13358-poc|2026-12-13T05:59:59Z"
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "refreshed": "2026-12-12T07:00:00Z",
        }))

        def capped(*args, **kwargs):
            kwargs["pushed_processed"].update([expired, processed_key])
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=capped), \
                patch.object(update_cves, "datetime", wraps=datetime) as utc_clock:
            utc_clock.now.return_value = datetime(2026, 12, 15, 6, tzinfo=timezone.utc)
            self.assertEqual(self.main(), 1)
        state = update_cves.load_discovery_state()
        self.assertNotIn("pushed", state)
        self.assertIn("pushed_retry_from", state)
        self.assertEqual(state["pushed_processed"], [processed_key])
        self.assertEqual(state["refreshed"], "2026-12-12T07:00:00Z")

    def test_pushed_backlog_step_does_not_report_complete_hourly_refresh(self):
        def partial_backlog(*args, **kwargs):
            kwargs["completed_pushed"].append(kwargs["pushed_window_end"] - timedelta(hours=1))
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=partial_backlog):
            self.assertEqual(self.main(), 1)
        state = update_cves.load_discovery_state()
        self.assertLess(datetime.fromisoformat(state["pushed"]), datetime.now(timezone.utc))

    def test_all_years_skips_redundant_pushed_name_search(self):
        def complete(*args, **kwargs):
            kwargs["completed_created"].append(kwargs["created_window_end"])
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=complete) as discover:
            self.assertEqual(self.main(all_years=True), 0)
        self.assertFalse(discover.call_args.kwargs["include_pushed_names"])
        state = update_cves.load_discovery_state()
        self.assertNotIn("pushed", state)
        self.assertNotIn("pushed_retry_from", state)

    def test_failed_ingestion_dry_run_and_filtered_run_preserve_checkpoint(self):
        original = '{"years":{"2025":"2026-09-01"},"created":"2026-09-01T07:05:00+00:00","pending":{}}'
        update_cves.DISCOVERY_STATE_FILE.write_text(original)
        for options, failure in [({}, True), ({"dry_run": True}, False), ({"cve": ["CVE-2026-1234"]}, False)]:
            with self.subTest(options=options), patch.object(update_cves, "discover_github_pocs", return_value={}), \
                    patch.object(update_cves, "sync_markdown", side_effect=RuntimeError("write failed") if failure else None,
                                 return_value=(update_cves.SyncStats(), {}, {})):
                if failure:
                    with self.assertRaisesRegex(RuntimeError, "write failed"):
                        self.main(**options)
                else:
                    self.main(**options)
                self.assertEqual(update_cves.DISCOVERY_STATE_FILE.read_text(), original)

    def test_missing_search_results_abort_before_checkpoint(self):
        client = update_cves.GitHubClient("token")
        graphql = {"repositoryCount": 2, "nodes": [{"nameWithOwner": "owner/poc"}],
                   "pageInfo": {"hasNextPage": False}}
        rest = {"repositoryCount": 2, "nodes": [{"nameWithOwner": "other/poc"}],
                "pageInfo": {"hasNextPage": False}}
        with patch.object(client, "search_page", side_effect=[graphql, rest]):
            with self.assertRaises(update_cves.IncompleteSearch) as caught:
                list(update_cves.search_range_pages(client, "CVE", "pushed", date(2026, 10, 6), date(2026, 10, 6)))
            self.assertEqual(caught.exception.count, 2)

    def test_single_day_rejects_matching_incomplete_api_results(self):
        query = date(2026, 11, 6)
        repo = {"nameWithOwner": "owner/poc", "url": "https://github.com/owner/poc", "description": None}
        graphql = {"data": {"search": {"repositoryCount": 2, "nodes": [repo],
                                       "pageInfo": {"hasNextPage": False}},
                            "rateLimit": {"remaining": 100}}}
        rest = {"total_count": 2, "incomplete_results": False,
                "items": [{"full_name": "owner/poc", "html_url": "https://github.com/owner/poc",
                           "description": None}]}
        with patch.object(update_cves, "http_json", side_effect=[graphql, rest]):
            with self.assertRaises(update_cves.IncompleteSearch):
                list(update_cves.search_range_pages(update_cves.GitHubClient("token"),
                    '"CVE-2026" poc in:readme', "pushed", query, query))

    def test_single_day_rejects_matching_paginated_shortfall(self):
        query = date(2026, 12, 6)
        names = [f"owner/poc-{index}" for index in range(100)]
        graphql = {"data": {"search": {"repositoryCount": 101,
                                       "nodes": [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                                                  "description": None} for name in names],
                                       "pageInfo": {"hasNextPage": False}},
                            "rateLimit": {"remaining": 100}}}
        first = {"total_count": 101, "incomplete_results": False,
                 "items": [{"full_name": name, "html_url": f"https://github.com/{name}",
                            "description": None} for name in names[:99]]}
        last = {"total_count": 101, "incomplete_results": False,
                "items": [{"full_name": names[99], "html_url": f"https://github.com/{names[99]}",
                           "description": None}]}
        with patch.object(update_cves, "http_json", side_effect=[graphql, first, last]), \
                patch.object(update_cves.time, "sleep"):
            with self.assertRaises(update_cves.IncompleteSearch):
                list(update_cves.search_range_pages(update_cves.GitHubClient("token"),
                    '"CVE-2026" exploit in:readme', "pushed", query, query))

    def test_single_day_rejects_unconfirmed_shortfall(self):
        query = date(2026, 11, 6)
        repo = {"nameWithOwner": "owner/poc", "url": "https://github.com/owner/poc", "description": None}
        graphql = {"data": {"search": {"repositoryCount": 2, "nodes": [repo],
                                       "pageInfo": {"hasNextPage": False}},
                            "rateLimit": {"remaining": 100}}}
        for rest in ({"total_count": 2, "incomplete_results": True,
                      "items": [{"full_name": "owner/poc", "html_url": "https://github.com/owner/poc",
                                 "description": None}]},
                     {"total_count": 2, "incomplete_results": False,
                      "items": [{"full_name": "other/poc", "html_url": "https://github.com/other/poc",
                                 "description": None}]}):
            with self.subTest(rest=rest), patch.object(update_cves, "http_json", side_effect=[graphql, rest]):
                with self.assertRaises(update_cves.IncompleteSearch):
                    list(update_cves.search_range_pages(update_cves.GitHubClient("token"),
                        '"CVE-2026" poc in:readme', "pushed", query, query))
    def test_single_day_rejects_matching_empty_shortfall(self):
        query = date(2026, 11, 6)
        graphql = {"data": {"search": {"repositoryCount": 1, "nodes": [],
                                       "pageInfo": {"hasNextPage": False}},
                            "rateLimit": {"remaining": 100}}}
        rest = {"total_count": 1, "incomplete_results": False, "items": []}
        with patch.object(update_cves, "http_json", side_effect=[graphql, rest]):
            with self.assertRaises(update_cves.IncompleteSearch):
                list(update_cves.search_range_pages(update_cves.GitHubClient("token"),
                    '"CVE-2026" poc in:readme', "pushed", query, query))

    def test_multi_day_rejects_matching_shortfall(self):
        start, end = date(2026, 11, 6), date(2026, 11, 7)
        repo = {"nameWithOwner": "owner/poc", "url": "https://github.com/owner/poc", "description": None}
        graphql = {"data": {"search": {"repositoryCount": 2, "nodes": [repo],
                                       "pageInfo": {"hasNextPage": False}},
                            "rateLimit": {"remaining": 100}}}
        rest = {"total_count": 2, "incomplete_results": False,
                "items": [{"full_name": "owner/poc", "html_url": "https://github.com/owner/poc",
                           "description": None}]}
        with patch.object(update_cves, "http_json", side_effect=[graphql, rest]):
            with self.assertRaises(update_cves.IncompleteSearch):
                list(update_cves.search_range_pages(update_cves.GitHubClient("token"),
                    '"CVE-2026" poc in:readme', "pushed", start, end))

    def test_single_day_rejects_api_count_disagreement(self):
        query = date(2026, 11, 6)
        repo = {"nameWithOwner": "owner/poc", "url": "https://github.com/owner/poc", "description": None}
        graphql = {"data": {"search": {"repositoryCount": 2, "nodes": [repo],
                                       "pageInfo": {"hasNextPage": False}},
                            "rateLimit": {"remaining": 100}}}
        rest = {"total_count": 3, "incomplete_results": False,
                "items": [{"full_name": "owner/poc", "html_url": "https://github.com/owner/poc",
                           "description": None}]}
        with patch.object(update_cves, "http_json", side_effect=[graphql, rest]):
            with self.assertRaises(update_cves.IncompleteSearch):
                list(update_cves.search_range_pages(update_cves.GitHubClient("token"),
                    '"CVE-2026" poc in:readme', "pushed", query, query))

    def test_reserved_candidate_is_visible_before_enrichment_and_rejection_withdraws_it(self):
        cve = "CVE-2026-1234"
        link = "https://github.com/example/CVE-2026-1234"
        record = {"cveMetadata": {"cveId": cve, "state": "RESERVED"}}
        with patch.object(update_cves, "discover_github_pocs", return_value={cve: [link]}), \
                patch.object(update_cves, "http_json", return_value=record):
            self.main()
        with patch.object(update_cves, "discover_github_pocs", return_value={}), \
                patch.object(update_cves, "http_json") as fetch:
            self.main()
            fetch.assert_not_called()
        state = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertEqual(state["pending"][cve]["status"], "RESERVED")
        path = update_cves.CVES / "2026" / f"{cve}.md"
        self.assertIn(link, path.read_text())
        self.assertIn(update_cves.PENDING_DESCRIPTION, path.read_text())
        records = json.loads(update_cves.RECORD_STATE_FILE.read_text())
        records[cve]["checked"] = "2020-01-01"
        update_cves.RECORD_STATE_FILE.write_text(json.dumps(records))
        record["cveMetadata"]["state"] = "REJECTED"
        with patch.object(update_cves, "discover_github_pocs", return_value={}), \
                patch.object(update_cves, "http_json", return_value=record):
            self.main()
        self.assertEqual(json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())["pending"], {})
        self.assertEqual(update_cves.markdown_record_status(path.read_text()), "REJECTED")
        self.assertIn(link, path.read_text())

    def test_unpublished_links_retry_after_checkpoint_has_advanced(self):
        cve = "CVE-2026-1234"
        link = "https://github.com/example/CVE-2026-1234"
        with patch.object(update_cves, "discover_github_pocs", return_value={cve: [link]}), \
                patch.object(update_cves, "http_json", return_value=None):
            self.main()
        state = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertEqual(state["pending"][cve]["github"], [link])
        records = json.loads(update_cves.RECORD_STATE_FILE.read_text())
        records[cve]["checked"] = "2020-01-01"
        update_cves.RECORD_STATE_FILE.write_text(json.dumps(records))
        record = {"cveMetadata": {"cveId": cve, "state": "PUBLISHED"},
                  "containers": {"cna": {"descriptions": [{"lang": "en", "value": "A vulnerability"}]}}}
        with patch.object(update_cves, "discover_github_pocs", return_value={}), \
                patch.object(update_cves, "http_json", return_value=record):
            self.main()
        self.assertIn(link, (update_cves.CVES / "2026" / f"{cve}.md").read_text())
        self.assertIn("A vulnerability", (update_cves.CVES / "2026" / f"{cve}.md").read_text())
        self.assertNotIn(update_cves.PENDING_DESCRIPTION, (update_cves.CVES / "2026" / f"{cve}.md").read_text())
        self.assertEqual(json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())["pending"], {})

    def test_local_backfill_records_a_utc_timestamp(self):
        record_state = self.root / "records.json"
        with patch.object(update_cves, "RECORD_STATE_FILE", record_state), \
                patch.object(update_cves, "load_record_state", return_value={}), \
                patch.object(update_cves, "http_json", return_value=None), \
                patch.object(update_cves, "record_dates", return_value=0), \
                patch.object(update_cves, "date", wraps=date) as local_date, \
                patch.object(update_cves, "datetime", wraps=datetime) as utc_clock:
            local_date.today.return_value = date(2026, 10, 7)
            utc_clock.now.return_value = datetime(2026, 10, 6, 22, 15, tzinfo=timezone.utc)
            update_cves.ensure_cve_entries(["CVE-2026-1234"], dry_run=False)
        self.assertEqual(json.loads(record_state.read_text())["CVE-2026-1234"]["checked"], "2026-10-06T22:15:00+00:00")

    def test_pending_metadata_retries_within_the_same_utc_day(self):
        now = datetime(2026, 10, 21, 14, 5, tzinfo=timezone.utc)
        for checked, due in (("2026-10-21", True), ("2026-10-21T13:00:00Z", True),
                             ("2026-10-21T13:45:00+00:00", False), ("2026-10-21T15:00:00+02:00", True)):
            with self.subTest(checked=checked):
                self.assertEqual(update_cves.retry_record({"checked": checked, "status": "UNAVAILABLE"}, now), due)
        self.assertFalse(update_cves.retry_record({"status": "REJECTED"}, now))

    def test_php2shell_pending_candidates_are_published_without_github_or_nvd(self):
        ids = ["CVE-2026-109618", "CVE-2026-109619"]
        link = "https://github.com/example/php2shell-poc"
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({"years": {"2026": "2026-10-20"}, "pending": {
            cve: {"github": [link], "references": [], "status": "UNAVAILABLE", "checked": "2026-10-21"}
            for cve in ids
        }}))
        with patch.object(update_cves, "discover_github_pocs") as search, \
                patch.object(update_cves, "http_json", return_value=None):
            self.assertEqual(self.main(skip_github=True, pending_only=True), 0)
        search.assert_not_called()
        with patch.object(build_site, "CVES", update_cves.CVES), \
                patch.object(build_site, "load_metadata", return_value={}), \
                patch.object(build_site, "load_dates", return_value={}), \
                patch("archive_pocs.load_records", return_value={}), \
                patch.object(build_site, "load_verified_references", return_value=set()):
            entries, _ = build_site.build_cve_list(set())
        self.assertEqual({row["cve"] for row in entries}, set(ids))
        self.assertTrue(all(row["metadata_pending"] and row["poc"] == [link] for row in entries))
        self.assertEqual(json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())["years"], {"2026": "2026-10-20"})

    def test_metadata_outage_preserves_successful_records_and_publishes_pending_links(self):
        ready, pending = "CVE-2026-109618", "CVE-2026-109619"
        record = {"cveMetadata": {"cveId": ready, "state": "PUBLISHED"},
                  "containers": {"cna": {"descriptions": [{"lang": "en", "value": "Official details"}]}}}
        def fetch(url, **kwargs):
            if url.endswith(ready):
                return record
            raise TimeoutError("CVE service unavailable")
        with patch.object(update_cves, "discover_github_pocs", return_value={
            cve: [f"https://github.com/example/{cve}"] for cve in [ready, pending]
        }), patch.object(update_cves, "http_json", side_effect=fetch):
            self.assertEqual(self.main(), 1)
        self.assertIn("Official details", (update_cves.CVES / "2026" / f"{ready}.md").read_text())
        self.assertIn(update_cves.PENDING_DESCRIPTION, (update_cves.CVES / "2026" / f"{pending}.md").read_text())
        self.assertEqual(set(json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())["pending"]), {pending})

    def test_partial_discovery_publishes_links_without_advancing_failed_year(self):
        cve = "CVE-2026-109618"
        update_cves.DISCOVERY_STATE_FILE.write_text('{"years":{"2026":"2026-10-20"},"pending":{}}')
        def discover(*args, **kwargs):
            kwargs["failures"].append("GitHub search: HTTP 502")
            kwargs["completed_years"].add(2025)
            kwargs["searched_ends"][2025] = kwargs["window_end"]
            return {cve: [f"https://github.com/example/{cve}"]}
        with patch.object(update_cves, "discover_github_pocs", side_effect=discover), \
                patch.object(update_cves, "http_json", return_value=None):
            self.assertEqual(self.main(), 1)
        state = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertEqual(state["years"]["2026"], "2026-10-20")
        self.assertIn("2025", state["years"])
        self.assertIn(cve, state["pending"])
        self.assertTrue((update_cves.CVES / "2026" / f"{cve}.md").exists())

    def test_one_failed_search_does_not_discard_other_queries(self):
        cve = "CVE-2026-109618"
        name = f"example/{cve}"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}", "description": "PoC"}
        def search(client, terms, *args):
            if '"CVE-2026" exploit' in terms:
                raise update_cves.IncompleteSearch("GitHub search returned only 1 of 2 repositories", 2)
            return [repo] if "2026" in terms else []
        failures, completed = [], set()
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve}"}, {name: [{"name": "poc.py"}]})):
            links = update_cves.discover_github_pocs("token", years=[2026, 2025], lookback_days=1,
                backfill=False, cve_filter=set(), failures=failures, completed_years=completed)
        self.assertEqual(links, {cve: [repo["url"]]})
        self.assertEqual(completed, {2025})
        self.assertEqual(len(failures), 1)

    def test_old_year_readme_lane_queues_exact_nested_reproducer(self):
        cve = "CVE-2022-25638"
        name = "jmc12138/RefineFSM"
        revision = "a" * 40
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": "Protocol state machine learning",
                "pushedAt": "2026-12-13T06:00:00Z",
                "defaultBranchRef": {"target": {"oid": revision}}}
        # Excerpt from RefineFSM's pinned README at 8d8e1df, not a synthetic
        # CVE heading: the actual repository keeps the reproducer nested.
        readme = ("### 3. Reproduce End-to-End wolfSSL 5.1.1 "
                  "(`CVE-2022-25638`) Conformance Recovery\n"
                  "```bash\n"
                  "bash experiments/wolfssl_cve_2022_25638/build_wolfssl_511.sh /tmp/wolfssl_511_repro\n"
                  "python3 experiments/wolfssl_cve_2022_25638/run_wolfssl_511_conformance.py \\\n"
                  "    --work /tmp/wolfssl_511_repro \\\n"
                  "    --out experiments/wolfssl_cve_2022_25638/results \\\n"
                  "    --nusmv-bin /path/to/NuSMV\n"
                  "```\n")
        pending, completed, current = {}, [], []
        with patch.object(update_cves, "search_range", return_value=[repo]), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves", return_value=set()), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: readme}, {name: [{"name": "experiments", "type": "tree"}]})):
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                description_pending=pending, completed_readme=completed,
                completed_readme_current=current)
        self.assertEqual(found, {})
        self.assertEqual(completed, [end])
        self.assertEqual(current, [end])
        self.assertEqual(pending[(cve, name.lower())]["revision"], revision)

    def test_generic_bootcamp_report_is_not_an_old_year_poc(self):
        cve, name = "CVE-2011-2523", "WardetWahaj/pseb-dfcs-bootcamp"
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        readme = ("This repository documents my practical work in the DFCS Bootcamp.\n"
                  "| vsftpd 2.3.4 backdoor | CVE-2011-2523 / CWE-78 | 9.8 | Critical |\n"
                  "Full grey-box VA/PT engagement: a Metasploit exploitation walkthrough "
                  "to root via the vsftpd backdoor.\n"
                  "| vsftpd 2.3.4 backdoor (CVE-2011-2523) | 9.8 | Critical |\n")
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": None, "pushedAt": "2026-12-12T11:11:48Z",
                "defaultBranchRef": {"target": {"oid": "a" * 40}},
                "root": {"entries": [{"name": "README.md", "type": "blob"},
                                     {"name": "s07-report", "type": "tree"},
                                     {"name": "s10-upload-exploitation", "type": "tree"}]},
                "readmeMd": {"text": readme}}
        self.assertTrue(update_cves.root_has_poc_artifact(repo, cve))
        self.assertEqual(update_cves.readme_old_cve_candidates(repo, 2024), set())
        pending, completed = {}, []
        with patch.object(update_cves, "search_range", return_value=[repo]), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: readme}, {name: repo["root"]["entries"]})):
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                description_pending=pending, completed_readme=completed)
        self.assertEqual(found, {})
        self.assertEqual(pending, {})
        self.assertEqual(completed, [end])

    def test_readme_disclaimer_and_cve_json_are_not_poc_evidence(self):
        cve, name = "CVE-2014-6271", "researcher/cve-catalogue"
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        readme = f"{cve}. No PoC available."
        roots = [{"name": f"{cve}.json", "type": "blob"}]
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "pushedAt": "2026-12-13T06:00:00Z",
                "defaultBranchRef": {"target": {"oid": "a" * 40}},
                "readmeMd": {"text": readme}, "root": {"entries": roots}}
        self.assertTrue(update_cves.root_has_cve_artifact(repo, cve))
        self.assertFalse(update_cves.readme_has_poc_context(readme, cve, name))
        self.assertEqual(update_cves.readme_old_cve_candidates(repo, 2024), set())
        pending = {}
        with patch.object(update_cves, "search_range", return_value=[repo]), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: readme}, {name: roots})):
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                description_pending=pending)
        self.assertEqual(found, {})
        self.assertEqual(pending, {})

    def test_metadata_only_cve_directories_drain_stale_review_queue(self):
        cves = ["CVE-1999-0428", "CVE-1999-0429"]
        name = "chnzzh/OpenSSL-CVE-lib"
        lower = name.lower()
        revision = "a" * 40
        end = datetime(2026, 12, 13, 12, tzinfo=timezone.utc)
        pushed_at = "2026-12-13T08:25:13Z"
        readme = "# OpenSSL CVE observer\n" + "\n".join(f"### {cve}\nNVD advisory text." for cve in cves)
        roots = [{"name": cve, "type": "tree"} for cve in cves]
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": None, "pushedAt": pushed_at,
                "defaultBranchRef": {"target": {"oid": revision}}}
        pending = {(cve, lower): {"cve": cve, "repository": name, "revision": revision}
                   for cve in cves}
        processed = {f"{lower}|{pushed_at}"}

        def github_json(url, **_kwargs):
            if url == update_cves.GITHUB_GRAPHQL_URL:
                return {"data": {"repo0": repo, "rateLimit": {"remaining": 500}}}
            self.assertIn("/git/trees/", url)
            return {"truncated": False, "tree": [
                *({"path": cve, "type": "tree", "sha": "b" * 40} for cve in cves),
                *({"path": f"{cve}/{cve}.json", "type": "blob"} for cve in cves)]}

        with patch.object(update_cves, "search_range", return_value=[]), \
                patch.object(update_cves, "http_json", side_effect=github_json), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves", return_value=set()), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: readme}, {name: roots})):
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                readme_processed=processed, description_pending=pending)
        self.assertEqual(found, {})
        self.assertEqual(pending, {})

    def test_cve_directory_with_nested_code_remains_a_candidate(self):
        cve = "CVE-2022-25638"
        repo = {"nameWithOwner": "researcher/cve-collection",
                "defaultBranchRef": {"target": {"oid": "b" * 40}},
                "root": {"entries": [{"name": cve, "type": "tree"}]},
                "readmeMd": {"text": f"Proof of concept for {cve} in {cve}/exploit.py."}}
        with patch.object(update_cves, "http_json", return_value={"truncated": False, "tree": [
                {"path": cve, "type": "tree", "sha": "b" * 40},
                {"path": f"{cve}/README.md", "type": "blob"},
                {"path": f"{cve}/exploit.py", "type": "blob"}]}):
            repo["_readme_nested_source_cves"] = update_cves.readme_nested_source_cves(repo, {})
        repo["_readme_cve_dirs"] = {cve}
        self.assertEqual(repo["_readme_nested_source_cves"], {cve})
        self.assertEqual(update_cves.readme_old_cve_candidates(repo, 2024), {cve})

    def test_readme_review_replay_does_not_hold_completed_hour(self):
        cve, name = "CVE-2022-25638", "researcher/nested-reproducer"
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "pushedAt": "2026-12-13T06:00:00Z",
                "defaultBranchRef": {"target": {"oid": "a" * 40}}}
        pending, completed, current = {}, [], []
        with patch.object(update_cves, "search_range", side_effect=lambda _client, terms, *_args:
                          [repo] if terms == "CVE- in:readme" else []), \
                patch.object(update_cves.source_artifacts, "load_reviews",
                             return_value=[{"cve": cve, "repository": name}]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves", return_value={cve}), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[name]), \
                patch.object(update_cves, "qualifying_repo_cves", return_value=set()), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Run experiments/{cve}/reproduce.py for {cve} PoC"},
                    {name: [{"name": "experiments", "type": "tree"}]})):
            update_cves.discover_github_pocs(
                "token", years=[2026], lookback_days=1, backfill=False, cve_filter=set(),
                include_created=True, created_window_end=end,
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                description_pending=pending, completed_readme=completed,
                completed_readme_current=current)
        self.assertIn((cve, name), pending)
        self.assertEqual(completed, [end])
        self.assertEqual(current, [end])

    def test_readme_review_replay_rotates_past_the_prior_batch(self):
        cve = "CVE-2014-6271"
        names = [f"researcher/pending-{index:02d}" for index in range(17)]
        pending = {(cve, name): {"cve": cve, "repository": name, "revision": "a" * 40}
                   for name in names}
        for row in list(pending.values())[:16]:
            row["last_replayed_at"] = "2026-12-12T06:00:00+00:00"
        queries = []

        def replay(_url, **kwargs):
            query = kwargs["data"]["query"]
            queries.append(query)
            aliases = len(re.findall(r"repo\d+:", query))
            return {"data": {**{f"repo{index}": None for index in range(aliases)},
                             "rateLimit": {"remaining": 500}}}

        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        with patch.object(update_cves, "search_range", return_value=[]), \
                patch.object(update_cves, "http_json", side_effect=replay), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                readme_processed=set(), description_pending=pending)
        self.assertEqual(len(queries), 1)
        self.assertIn('name: "pending-16"', queries[0])
        self.assertNotIn('name: "pending-15"', queries[0])

    def test_readme_current_hydrates_more_than_old_count_ceiling(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        names = [f"researcher/repo-{index:04d}" for index in range(1201)]
        repos = [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                  "pushedAt": (end - timedelta(hours=3) + timedelta(seconds=index * 8)).isoformat()}
                 for index, name in enumerate(names)]
        processed, completed, current, hydrated = set(), [], [], []

        def search(_client, _terms, _qualifier, low, high):
            found = [repo for repo in repos if low <= datetime.fromisoformat(repo["pushedAt"]) <= high]
            self.assertLess(len(found), 1000)
            return found

        def readmes(_client, batch):
            hydrated.extend(batch)
            return set(batch), {name: "Research notes" for name in batch}, {name: [] for name in batch}

        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                readme_budget_seconds=480,
                readme_processed=processed, completed_readme=completed,
                completed_readme_current=current)
        self.assertEqual(set(hydrated), set(names))
        self.assertEqual(completed, [end])
        self.assertEqual(current, [end])
        self.assertEqual(len(processed), len(names))

    def test_readme_backlog_cap_does_not_consume_current_capacity(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        recent, old = "researcher/z-current", "researcher/a-backlog"
        repos = {
            recent: {"nameWithOwner": recent, "url": f"https://github.com/{recent}",
                     "pushedAt": "2026-12-13T06:00:00Z"},
            old: {"nameWithOwner": old, "url": f"https://github.com/{old}",
                  "pushedAt": "2026-12-13T01:00:00Z"},
        }
        hydrated, completed, current = [], [], []

        def search(_client, _terms, _qualifier, low, _high):
            return [repos[recent]] if low >= end - timedelta(hours=3) else [repos[old]]

        def readmes(_client, batch):
            hydrated.extend(batch)
            return set(batch), {name: "Research notes" for name in batch}, {name: [] for name in batch}

        with patch.object(update_cves, "README_BACKLOG_CANDIDATE_LIMIT", 0), \
                patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=6)).isoformat(),
                readme_processed=set(), completed_readme=completed,
                completed_readme_current=current)
        self.assertEqual(hydrated, [recent])
        self.assertEqual(current, [end])
        self.assertEqual(completed, [])

    def test_failed_current_candidate_ages_out_and_recovers_from_saved_retry(self):
        first = datetime(2026, 12, 13, 12, tzinfo=timezone.utc)
        pushed = first - timedelta(hours=2, minutes=45)
        name = "researcher/missed-current"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "pushedAt": pushed.isoformat()}
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "readme": (first - timedelta(hours=1)).isoformat(),
            "readme_current": (first - timedelta(hours=1)).isoformat(),
        }))
        searches, fetched = [], []

        def search(_client, _terms, _qualifier, low, high):
            searches.append((low, high))
            return [repo] if low <= pushed <= high else []

        def readmes(_client, batch):
            fetched.extend(batch)
            if len(fetched) == 1:
                raise RuntimeError("README response was interrupted")
            return set(batch), {name: "Research notes" for name in batch}, {name: [] for name in batch}

        with patch.object(update_cves, "datetime", wraps=datetime) as clock, \
                patch.dict("os.environ", {"GITHUB_TOKEN": "test"}), \
                patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            clock.now.return_value = first
            self.assertEqual(self.main(readme_only=True, readme_budget_seconds=480), 1)
            saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
            self.assertEqual(saved["readme_retry_from"], (first - timedelta(hours=3)).isoformat())
            self.assertNotIn(f"{name}|{pushed.isoformat()}", saved.get("readme_processed", []))
            self.assertFalse(update_cves.readme_coverage_is_contiguous(saved))
            searches.clear()
            clock.now.return_value = first + timedelta(hours=1)
            self.assertEqual(self.main(readme_only=True, readme_budget_seconds=480), 0)
        self.assertEqual(fetched, [name, name])
        self.assertTrue(any(low <= pushed <= high for low, high in searches))
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertNotIn("readme_retry_from", saved)
        self.assertEqual(saved["readme"], (first + timedelta(hours=1)).isoformat())
        self.assertTrue(update_cves.readme_coverage_is_contiguous(saved))

    def test_legacy_failed_current_window_seeds_retry_before_search(self):
        end = datetime(2026, 12, 13, 13, tzinfo=timezone.utc)
        pushed = end - timedelta(hours=4, minutes=15)
        name = "researcher/legacy-gap"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "pushedAt": pushed.isoformat()}
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "readme": (end - timedelta(hours=1)).isoformat(),
            "readme_current": (end - timedelta(hours=2)).isoformat(),
        }))
        searches, fetched = [], []

        def search(_client, _terms, _qualifier, low, high):
            searches.append((low, high))
            return [repo] if low <= pushed <= high else []

        def readmes(_client, batch):
            fetched.extend(batch)
            return set(batch), {name: "Research notes" for name in batch}, {name: [] for name in batch}

        with patch.object(update_cves, "datetime", wraps=datetime) as clock, \
                patch.dict("os.environ", {"GITHUB_TOKEN": "test"}), \
                patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            clock.now.return_value = end
            self.assertEqual(self.main(readme_only=True, readme_budget_seconds=480), 0)
        self.assertTrue(any(low <= pushed <= high for low, high in searches))
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertNotIn("readme_retry_from", saved)
        self.assertEqual(fetched, [name])
        self.assertTrue(update_cves.readme_coverage_is_contiguous(saved))

    def test_healthy_readme_checkpoint_does_not_seed_legacy_retry(self):
        end = datetime(2026, 12, 13, 12, tzinfo=timezone.utc)
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "readme": (end - timedelta(hours=1)).isoformat(),
            "readme_current": (end - timedelta(hours=1)).isoformat(),
        }))

        checkpoints = []

        def discovery(_token, **kwargs):
            checkpoints.append(kwargs["readme_checkpoint"])
            kwargs["completed_readme"].append(kwargs["readme_window_end"])
            kwargs["completed_readme_current"].append(kwargs["readme_window_end"])
            return {}

        with patch.object(update_cves, "datetime", wraps=datetime) as clock, \
                patch.object(update_cves, "discover_github_pocs", side_effect=discovery):
            clock.now.return_value = end
            self.assertEqual(self.main(readme_only=True), 0)
            saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
            self.assertTrue(saved["readme_retry_migrated"])
            self.assertNotIn("readme_retry_from", saved)
            clock.now.return_value = end + timedelta(hours=2)
            self.assertEqual(self.main(readme_only=True), 0)
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertNotIn("readme_retry_from", saved)
        self.assertEqual(checkpoints, [(end - timedelta(hours=1)).isoformat(), end.isoformat()])

    def test_advanced_legacy_backlog_replays_failed_current_within_an_hour(self):
        end = datetime(2026, 12, 13, 12, tzinfo=timezone.utc)
        pushed = end - timedelta(hours=3, minutes=10)
        name = "researcher/early-gap"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "pushedAt": pushed.isoformat()}
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "readme": (end - timedelta(minutes=15)).isoformat(),
            "readme_current": (end - timedelta(hours=1)).isoformat(),
        }))
        fetched = []

        def search(_client, _terms, _qualifier, low, high):
            return [repo] if low <= pushed <= high else []

        def readmes(_client, batch):
            fetched.extend(batch)
            return set(batch), {name: "Research notes" for name in batch}, {name: [] for name in batch}

        with patch.object(update_cves, "datetime", wraps=datetime) as clock, \
                patch.dict("os.environ", {"GITHUB_TOKEN": "test"}), \
                patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            clock.now.return_value = end
            self.assertEqual(self.main(readme_only=True, readme_budget_seconds=480), 0)
        self.assertEqual(fetched, [name])
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertTrue(saved["readme_retry_migrated"])
        self.assertNotIn("readme_retry_from", saved)
        self.assertTrue(update_cves.readme_coverage_is_contiguous(saved))

    def test_pending_only_does_not_migrate_readme_retry(self):
        end = datetime(2026, 12, 13, 13, tzinfo=timezone.utc)
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "readme": (end - timedelta(hours=1)).isoformat(),
            "readme_current": (end - timedelta(hours=2)).isoformat(),
        }))
        with patch.object(update_cves, "datetime", wraps=datetime) as clock:
            clock.now.return_value = end
            self.assertEqual(self.main(pending_only=True, skip_github=True, skip_cvelist=True), 0)
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertNotIn("readme_retry_migrated", saved)
        self.assertNotIn("readme_retry_from", saved)

    def test_missing_current_checkpoint_rewinds_legacy_backlog(self):
        end = datetime(2026, 12, 13, 13, tzinfo=timezone.utc)
        frontier = end - timedelta(hours=1)
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "readme": frontier.isoformat(),
        }))

        def discovery(_token, **kwargs):
            self.assertEqual(kwargs["readme_checkpoint"], (frontier - timedelta(days=1)).isoformat())
            kwargs["completed_readme"].append(frontier - timedelta(hours=21))
            kwargs["completed_readme_current"].append(end)
            return {}

        with patch.object(update_cves, "datetime", wraps=datetime) as clock, \
                patch.object(update_cves, "discover_github_pocs", side_effect=discovery):
            clock.now.return_value = end
            self.assertEqual(self.main(readme_only=True), 0)
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertTrue(saved["readme_retry_migrated"])
        self.assertEqual(saved["readme_retry_from"], (frontier - timedelta(hours=21)).isoformat())
        self.assertFalse(update_cves.readme_coverage_is_contiguous(saved))

    def test_partial_retry_reports_earliest_outstanding_readme_hour(self):
        end = datetime(2026, 12, 13, 13, tzinfo=timezone.utc)
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "readme": (end - timedelta(hours=1)).isoformat(),
            "readme_retry_from": (end - timedelta(hours=5)).isoformat(),
            "readme_current": (end - timedelta(hours=1)).isoformat(),
        }))

        def discovery(_token, **kwargs):
            self.assertEqual(kwargs["readme_checkpoint"], (end - timedelta(hours=5)).isoformat())
            kwargs["completed_readme"].append(end - timedelta(hours=4))
            kwargs["completed_readme_current"].append(end)
            return {}

        output = io.StringIO()
        with patch.object(update_cves, "datetime", wraps=datetime) as clock, \
                patch.object(update_cves, "discover_github_pocs", side_effect=discovery), \
                redirect_stdout(output):
            clock.now.return_value = end
            self.assertEqual(self.main(readme_only=True), 0)
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertEqual(saved["readme_retry_from"], (end - timedelta(hours=4)).isoformat())
        self.assertFalse(update_cves.readme_coverage_is_contiguous(saved))
        self.assertIn("backlog lag 4.0h", output.getvalue())
        self.assertIn(f"backlog remains from {(end - timedelta(hours=4)).isoformat()}", output.getvalue())

    def test_readme_dry_run_reports_projected_backlog_without_writing_state(self):
        end = datetime(2026, 12, 13, 12, tzinfo=timezone.utc)
        original = {"years": {}, "pending": {}, "readme": (end - timedelta(hours=1)).isoformat(),
                    "readme_current": (end - timedelta(hours=1)).isoformat(),
                    "readme_retry_migrated": True}
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps(original))

        def discovery(_token, **kwargs):
            kwargs["completed_readme"].append(end)
            kwargs["completed_readme_current"].append(end)
            return {}

        output = io.StringIO()
        with patch.object(update_cves, "datetime", wraps=datetime) as clock, \
                patch.object(update_cves, "discover_github_pocs", side_effect=discovery), \
                redirect_stdout(output):
            clock.now.return_value = end
            self.assertEqual(self.main(readme_only=True, dry_run=True), 0)
        self.assertEqual(json.loads(update_cves.DISCOVERY_STATE_FILE.read_text()), original)
        self.assertIn("backlog lag 0.0h", output.getvalue())
        self.assertNotIn("README backlog remains", output.getvalue())

    def test_new_current_failure_keeps_older_retry_boundary(self):
        end = datetime(2026, 12, 13, 13, tzinfo=timezone.utc)
        earliest = end - timedelta(hours=4)
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "readme": (end - timedelta(hours=1)).isoformat(),
            "readme_retry_from": earliest.isoformat(),
            "readme_current": (end - timedelta(hours=1)).isoformat(),
        }))

        def discovery(_token, **kwargs):
            self.assertEqual(kwargs["readme_checkpoint"], earliest.isoformat())
            return {}

        with patch.object(update_cves, "datetime", wraps=datetime) as clock, \
                patch.object(update_cves, "discover_github_pocs", side_effect=discovery):
            clock.now.return_value = end
            self.assertEqual(self.main(readme_only=True), 1)
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertEqual(saved["readme_retry_from"], earliest.isoformat())
        self.assertFalse(update_cves.readme_coverage_is_contiguous(saved))

    def test_pending_backlog_does_not_displace_current_hydration_batches(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        current_pushed = end - timedelta(hours=1)
        backlog_pushed = end - timedelta(hours=4)
        current = [f"researcher/current-{index:02d}" for index in range(40)]
        backlog = "researcher/pending-backlog"
        repos = {name: {"nameWithOwner": name, "url": f"https://github.com/{name}",
                        "pushedAt": current_pushed.isoformat()} for name in current}
        repos[backlog] = {"nameWithOwner": backlog, "url": f"https://github.com/{backlog}",
                          "pushedAt": backlog_pushed.isoformat()}
        def search(_client, _terms, _qualifier, low, high):
            if low <= current_pushed <= high:
                return [repos[name] for name in current]
            return [repos[backlog]] if low <= backlog_pushed <= high else []

        for pending_name in (backlog, "researcher/old-backlog"):
            for backlog_cap in (0, 1):
                pending = {("CVE-2024-12345", pending_name): {
                    "cve": "CVE-2024-12345", "repository": pending_name, "revision": "a" * 40,
                }}
                batches, completed_current = [], []
                first_four = Barrier(4)

                def readmes(_client, batch):
                    batches.append(batch)
                    if len(batches) <= 4:
                        first_four.wait(timeout=5)
                    return set(batch), {name: "Research notes" for name in batch}, \
                        {name: [] for name in batch}

                replay = {"data": {"repo0": {**repos[backlog], "description": None},
                                   "rateLimit": {"remaining": 500}}}
                with self.subTest(backlog_cap=backlog_cap, pending_name=pending_name), \
                        patch.object(update_cves, "README_BACKLOG_CANDIDATE_LIMIT", backlog_cap), \
                        patch.object(update_cves, "search_range", side_effect=search), \
                        patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                        patch.object(update_cves.source_artifacts, "reviewed_cves", return_value=set()), \
                        patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                        patch.object(update_cves, "http_json", return_value=replay) as http, \
                        patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
                    update_cves.discover_github_pocs(
                        "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                        include_readmes=True, readme_window_end=end,
                        readme_checkpoint=(end - timedelta(hours=6)).isoformat(),
                        description_pending=pending, readme_processed=set(),
                        completed_readme_current=completed_current)
                self.assertEqual({name for batch in batches[:4] for name in batch}, set(current))
                self.assertEqual(completed_current, [end])
                self.assertEqual(http.call_count, int(pending_name != backlog))
                self.assertEqual(backlog in {name for batch in batches for name in batch}, backlog_cap == 1)

    def test_processed_pending_replay_runs_after_current_batches(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        current = [f"researcher/current-{index:02d}" for index in range(40)]
        backlog = "researcher/processed-backlog"
        pushed = (end - timedelta(hours=4)).isoformat()
        repos = [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                  "pushedAt": (end - timedelta(hours=1)).isoformat()} for name in current]
        repos.append({"nameWithOwner": backlog, "url": f"https://github.com/{backlog}",
                      "pushedAt": pushed})
        pending = {("CVE-2024-12345", backlog): {
            "cve": "CVE-2024-12345", "repository": backlog, "revision": "a" * 40,
        }}
        batches, first_four, completed_current = [], Barrier(4), []

        def search(_client, _terms, _qualifier, low, high):
            return [repo for repo in repos if low <= datetime.fromisoformat(repo["pushedAt"]) <= high]

        def readmes(_client, batch):
            batches.append(batch)
            if len(batches) <= 4:
                first_four.wait(timeout=5)
            return set(batch), {name: "Research notes" for name in batch}, {name: [] for name in batch}

        with patch.object(update_cves, "README_BACKLOG_CANDIDATE_LIMIT", 0), \
                patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves", return_value=set()), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=6)).isoformat(),
                description_pending=pending,
                readme_processed={f"{backlog}|{pushed}"},
                completed_readme_current=completed_current)
        self.assertEqual({name for batch in batches[:4] for name in batch}, set(current))
        self.assertEqual(batches[4], [backlog])
        self.assertEqual(completed_current, [end])

    def test_seventeenth_processed_replay_stays_queued_outside_backlog_cap(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        names = [f"researcher/pending-{index:02d}" for index in range(17)]
        pushed = (end - timedelta(hours=1)).isoformat()
        repos = [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                  "pushedAt": pushed} for name in names]
        pending = {("CVE-2024-12345", name): {
            "cve": "CVE-2024-12345", "repository": name, "revision": "a" * 40,
        } for name in names}
        hydrated = []

        def search(_client, _terms, _qualifier, low, high):
            return repos if low <= datetime.fromisoformat(pushed) <= high else []

        def readmes(_client, batch):
            hydrated.extend(batch)
            return set(batch), {name: "Research notes" for name in batch}, {name: [] for name in batch}

        with patch.object(update_cves, "README_BACKLOG_CANDIDATE_LIMIT", 0), \
                patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves", return_value=set()), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                readme_processed={f"{name}|{pushed}" for name in names},
                description_pending=pending)
        self.assertEqual(set(hydrated), set(names[:16]))
        self.assertNotIn(names[16], hydrated)

    def test_missing_replay_lookup_follows_current_classification(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        current, missing = "researcher/current", "researcher/old-pending"
        repo = {"nameWithOwner": current, "url": f"https://github.com/{current}",
                "pushedAt": (end - timedelta(hours=1)).isoformat()}
        pending = {("CVE-2024-12345", missing): {
            "cve": "CVE-2024-12345", "repository": missing, "revision": "a" * 40,
        }}
        events, completed_current, failures = [], [], []

        def search(_client, _terms, _qualifier, low, high):
            return [repo] if low <= datetime.fromisoformat(repo["pushedAt"]) <= high else []

        def readmes(_client, batch):
            events.append("hydrate current")
            return set(batch), {current: "Research notes"}, {current: []}

        def classify(_repo, _year):
            events.append("classify current")
            return set()

        def replay(_url, **_kwargs):
            events.append("lookup missing")
            raise TimeoutError("old replay stalled")

        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves, "http_json", side_effect=replay), \
                patch.object(update_cves, "readme_old_cve_candidates", side_effect=classify), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves", return_value=set()), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                description_pending=pending,
                completed_readme_current=completed_current, failures=failures)
        self.assertEqual(events, ["hydrate current", "classify current", "lookup missing"])
        self.assertEqual(completed_current, [end])
        self.assertEqual(len(failures), 1)
        self.assertIn("old replay stalled", failures[0])

    def test_alias_tree_replay_upgrades_a_synthetic_description_window(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        canonical, old_name = "researcher/canonical", "researcher/old-tree"
        repo = {"nameWithOwner": canonical, "url": f"https://github.com/{canonical}",
                "description": None, "pushedAt": (end - timedelta(hours=4)).isoformat()}
        pending = {("CVE-2024-12345", canonical): {
            "cve": "CVE-2024-12345", "repository": canonical, "revision": "a" * 40,
        }}
        tree_progress = {old_name: {"revision": "a" * 40, "trees": {"b" * 40: False}}}
        replay = {"data": {"repo0": repo, "repo1": repo, "rateLimit": {"remaining": 500}}}
        completed_current, failures = [], []

        def readmes(_client, _batch):
            raise RuntimeError("replayed tree still unavailable")

        with patch.object(update_cves, "search_range", return_value=[]), \
                patch.object(update_cves, "http_json", return_value=replay), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves", return_value=set()), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                description_pending=pending, readme_tree_progress=tree_progress,
                completed_readme_current=completed_current, failures=failures)
        self.assertEqual(completed_current, [])
        self.assertEqual(len(failures), 1)
        self.assertNotIn(old_name, tree_progress)
        self.assertIn(canonical, tree_progress)

    def test_failed_backlog_batch_keeps_current_revisions(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        current = [f"researcher/current-{index:02d}" for index in range(39)]
        backlog = "researcher/failing-backlog"
        repos = [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                  "pushedAt": (end - timedelta(hours=1)).isoformat()} for name in current]
        repos.append({"nameWithOwner": backlog, "url": f"https://github.com/{backlog}",
                      "pushedAt": (end - timedelta(hours=4)).isoformat()})
        processed, completed_current, failures = set(), [], []

        def search(_client, _terms, _qualifier, low, high):
            return [repo for repo in repos if low <= datetime.fromisoformat(repo["pushedAt"]) <= high]

        def readmes(_client, batch):
            if backlog in batch:
                raise update_cves.GitHubRateLimitError("backlog quota exhausted")
            return set(batch), {name: "Research notes" for name in batch}, {name: [] for name in batch}

        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=6)).isoformat(),
                readme_processed=processed, completed_readme_current=completed_current,
                failures=failures)
        self.assertEqual(len(processed), len(current))
        self.assertEqual(completed_current, [end])
        self.assertEqual(len(failures), 1)
        self.assertIn("backlog quota exhausted", failures[0])

    def test_renamed_backlog_tree_keeps_its_window_and_progress(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        current, backlog, old_name = ("researcher/current", "researcher/backlog", "researcher/old-backlog")
        repos = [{"nameWithOwner": current, "url": f"https://github.com/{current}",
                  "pushedAt": (end - timedelta(hours=1)).isoformat()},
                 {"nameWithOwner": backlog, "url": f"https://github.com/{backlog}",
                  "pushedAt": (end - timedelta(hours=4)).isoformat()}]

        def search(_client, _terms, _qualifier, low, high):
            return [repo for repo in repos if low <= datetime.fromisoformat(repo["pushedAt"]) <= high]

        for backlog_cap in (0, 1):
            original_progress = {"revision": "a" * 40, "trees": {"b" * 40: False}}
            progress = {old_name: json.loads(json.dumps(original_progress))}
            completed_backlog, completed_current, failures = [], [], []

            def readmes(_client, batch):
                if backlog in batch:
                    raise RuntimeError("backlog tree unavailable")
                return set(batch), {name: "Research notes" for name in batch}, {name: [] for name in batch}

            replay = {"data": {"repo0": {**repos[1], "description": None},
                               "rateLimit": {"remaining": 500}}}
            with self.subTest(backlog_cap=backlog_cap), \
                    patch.object(update_cves, "README_BACKLOG_CANDIDATE_LIMIT", backlog_cap), \
                    patch.object(update_cves, "search_range", side_effect=search), \
                    patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                    patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                    patch.object(update_cves, "http_json", return_value=replay), \
                    patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
                update_cves.discover_github_pocs(
                    "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                    include_readmes=True, readme_window_end=end,
                    readme_checkpoint=(end - timedelta(hours=6)).isoformat(),
                    readme_tree_progress=progress, completed_readme=completed_backlog,
                    completed_readme_current=completed_current,
                    failures=failures)
            self.assertEqual(completed_current, [end])
            self.assertEqual(completed_backlog, [end - timedelta(hours=5), end - timedelta(hours=4)])
            self.assertNotIn(old_name, progress)
            self.assertEqual(progress[backlog], original_progress)
            self.assertEqual(bool(failures), backlog_cap == 1)

    def test_readme_rate_limit_does_not_discard_other_lane_checkpoints(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        created, pushed, backlog, current, failures = [], [], [], [], []

        def search(_client, terms, *_args):
            if terms == "CVE- in:readme":
                raise update_cves.GitHubRateLimitError("GitHub quota exhausted")
            return []

        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_created=True, created_window_end=end, completed_created=created,
                include_pushed_names=True, pushed_window_end=end, completed_pushed=pushed,
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                completed_readme=backlog, completed_readme_current=current,
                failures=failures)
        self.assertEqual(created, [end])
        self.assertEqual(pushed, [end])
        self.assertEqual(backlog, [])
        self.assertEqual(current, [])
        self.assertIn("quota exhausted", failures[0])

    def test_recent_readme_scan_completes_overlapping_backlog_once(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        calls, completed, current = [], [], []

        def search(_client, _terms, _qualifier, low, high):
            calls.append((low, high))
            return []

        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False,
                cve_filter=set(), include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                completed_readme=completed, completed_readme_current=current)
        self.assertEqual(completed, [end])
        self.assertEqual(current, [end])
        self.assertEqual(len(calls), 19)
        self.assertEqual(calls[0][0], end - timedelta(hours=3))

    def test_failed_current_readme_candidate_blocks_overlapping_checkpoint(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        name = "researcher/CVE-2022-0847"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "pushedAt": "2026-12-13T06:30:00Z"}
        backlog, current, failures = [], [], []

        with patch.object(update_cves, "search_range", return_value=[repo]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes",
                             side_effect=RuntimeError("README unavailable")), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False,
                cve_filter=set(), include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                completed_readme=backlog, completed_readme_current=current,
                failures=failures)
        self.assertEqual(backlog, [])
        self.assertEqual(current, [])
        self.assertTrue(failures)

    def test_unsubmitted_readme_batch_does_not_complete_another_year(self):
        end = date(2026, 12, 13)
        current = [
            {"nameWithOwner": f"a/CVE-2026-{10000 + index}",
             "url": f"https://github.com/a/CVE-2026-{10000 + index}"}
            for index in range(40)
        ]
        older = {"nameWithOwner": "z/CVE-2025-99999",
                 "url": "https://github.com/z/CVE-2025-99999"}
        completed, failures = set(), []

        def search(_client, terms, *_args):
            if "CVE-2026" in terms:
                return current
            if "CVE-2025" in terms:
                return [older]
            return []

        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.GitHubClient, "fetch_readmes",
                             side_effect=update_cves.GitHubRateLimitError("quota exhausted")), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[2026, 2025], lookback_days=1, backfill=False,
                cve_filter=set(), window_end=end, failures=failures,
                completed_years=completed)
        self.assertNotIn(2025, completed)
        self.assertTrue(failures)

    def test_readme_budget_does_not_complete_unsearched_hour(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        completed, current = [], []
        with patch.object(update_cves.time, "monotonic", side_effect=[0, 2]), \
                patch.object(update_cves, "search_range") as search, \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                readme_budget_seconds=1, completed_readme=completed,
                completed_readme_current=current)
        search.assert_not_called()
        self.assertEqual(completed, [])
        self.assertEqual(current, [])

    def test_readme_budget_defers_backlog_before_or_during_search(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        checkpoint = (end - timedelta(hours=4)).isoformat()
        for cutoff_before_request in (True, False):
            calls, failures, completed, current = [], [], [], []
            clock = [0.0]

            def search(_client, start, stop, _deadline):
                calls.append((start, stop))
                if len(calls) == 1:
                    if cutoff_before_request:
                        clock[0] = 361.0
                    return []
                raise update_cves.ReadmeBudgetExhausted("backlog request interrupted")

            with self.subTest(before=cutoff_before_request), \
                    patch.object(update_cves.time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(update_cves, "search_readme_window", side_effect=search), \
                    patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
                update_cves.discover_github_pocs(
                    "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                    include_readmes=True, readme_window_end=end,
                    readme_checkpoint=checkpoint, readme_budget_seconds=360,
                    failures=failures, completed_readme=completed,
                    completed_readme_current=current)
            self.assertEqual(failures, [])
            self.assertEqual(completed, [])
            self.assertEqual(current, [end])
            self.assertEqual(len(calls), 1 if cutoff_before_request else 2)

    def test_readme_tree_scan_receives_only_old_year_cves(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        old, current_id = "CVE-2022-25638", "CVE-2026-1234"
        name = "researcher/cve-collection"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "pushedAt": "2026-12-13T06:00:00Z",
                "defaultBranchRef": {"target": {"oid": "a" * 40}}}
        roots = [{"name": cve, "type": "tree"} for cve in (old, current_id)]
        with patch.object(update_cves, "search_readme_window", return_value=[repo]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Research notes for {old} and {current_id}"},
                    {name: roots}, {name: "a" * 40}, {})), \
                patch.object(update_cves, "readme_nested_source_cves", return_value=set()) as scan, \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, window_end=end.date(),
                readme_checkpoint=end.isoformat(), readme_processed=set())
        scan.assert_called_once()
        self.assertEqual(scan.call_args.kwargs["allowed_cves"], {old})

    def test_interrupted_backlog_tree_defers_without_failing_current_hour(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        name, cve = "researcher/old-collection", "CVE-2022-25638"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "pushedAt": "2026-12-13T03:30:00Z"}
        calls, failures, completed, current = [], [], [], []

        def search(_client, _start, _stop, _deadline):
            calls.append(1)
            return [] if len(calls) == 1 else [repo]

        with patch.object(update_cves, "search_readme_window", side_effect=search), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve}"},
                    {name: [{"name": cve, "type": "tree"}]}, {name: "a" * 40}, {})), \
                patch.object(update_cves, "readme_nested_source_cves",
                             side_effect=update_cves.ReadmeBudgetExhausted("tree interrupted")), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=4)).isoformat(),
                readme_processed=set(), readme_budget_seconds=360,
                failures=failures, completed_readme=completed,
                completed_readme_current=current)
        self.assertEqual(failures, [])
        self.assertEqual(completed, [])
        self.assertEqual(current, [end])

    def test_backlog_search_reserves_time_for_current_hydration(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        name = "researcher/current-reproducer"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "pushedAt": "2026-12-13T06:30:00Z"}
        clock = [0.0]
        calls, failures, completed, current = [], [], [], []
        processed = set()

        def search(_client, _start, _stop, _deadline):
            calls.append(1)
            clock[0] = 185.0
            return [repo]

        with patch.object(update_cves.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(update_cves, "search_readme_window", side_effect=search), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: "Research notes"}, {name: []}, {name: "a" * 40}, {})), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=4)).isoformat(),
                readme_processed=processed, readme_budget_seconds=480,
                failures=failures, completed_readme=completed,
                completed_readme_current=current)
        self.assertEqual(len(calls), 1)
        self.assertEqual(failures, [])
        self.assertEqual(current, [end])
        self.assertEqual(completed, [])
        self.assertEqual(processed, {f"{name}|{repo['pushedAt']}"})

    def test_short_budget_can_complete_an_empty_current_window(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        current = []
        with patch.object(update_cves, "search_readme_window", return_value=[]) as search, \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=end.isoformat(), readme_budget_seconds=150,
                completed_readme_current=current)
        search.assert_called_once()
        self.assertEqual(current, [end])

    def test_classification_crossing_readme_budget_keeps_current_incomplete(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        cve, name, revision = "CVE-2022-25638", "researcher/old-collection", "a" * 40
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": None, "pushedAt": "2026-12-13T07:30:00Z"}
        clock = [0.0]
        current, processed, failures = [], set(), []
        def classify(*_args):
            clock[0] = 1000.0
            return {cve}
        with patch.object(update_cves.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(update_cves, "search_readme_window", return_value=[repo]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve}"},
                    {name: [{"name": "exploit.py", "type": "blob"}]}, {name: revision}, {})), \
                patch.object(update_cves, "readme_old_cve_candidates", return_value={cve}), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves, "qualifying_repo_cves", side_effect=classify) as classifier, \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                readme_processed=processed, readme_budget_seconds=480,
                completed_readme_current=current, failures=failures)
        classifier.assert_called_once()
        self.assertEqual(found, {})
        self.assertEqual(processed, set())
        self.assertEqual(current, [])

    def test_empty_readme_candidate_after_budget_is_not_processed(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        name, revision = "researcher/large-catalogue", "a" * 40
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": None, "pushedAt": "2026-12-13T07:30:00Z"}
        clock = [0.0]
        def candidates(*_args):
            clock[0] = 1000.0
            return set()
        current, processed, failures = [], set(), []
        with patch.object(update_cves.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(update_cves, "search_readme_window", return_value=[repo]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: "A large CVE catalogue"}, {name: []}, {name: revision}, {})), \
                patch.object(update_cves, "readme_old_cve_candidates", side_effect=candidates) as classify, \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                readme_processed=processed, readme_budget_seconds=480,
                failures=failures, completed_readme_current=current)
        classify.assert_called_once()
        self.assertEqual(processed, set())
        self.assertEqual(current, [])

    def test_budget_during_review_queue_update_restores_existing_row(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        name, cve, revision = "researcher/old-collection", "CVE-2022-25638", "a" * 40
        row = {"cve": cve, "repository": name, "revision": revision,
               "last_replayed_at": "2026-12-12T07:00:00+00:00"}
        pending = {(cve, name): row.copy()}
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": None, "pushedAt": "2026-12-13T07:30:00Z"}
        clock = [0.0]
        def source_paths(_repo):
            clock[0] = 1000.0
            return {cve}
        current, processed, failures = [], set(), []
        with patch.object(update_cves.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(update_cves, "search_readme_window", return_value=[repo]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve}"},
                    {name: [{"name": cve, "type": "tree"}]}, {name: revision}, {})), \
                patch.object(update_cves, "readme_nested_source_cves", return_value=set()), \
                patch.object(update_cves, "readme_old_cve_candidates", return_value={cve}), \
                patch.object(update_cves, "qualifying_repo_cves", return_value=set()), \
                patch.object(update_cves, "readme_source_path_cves", side_effect=source_paths), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                readme_processed=processed, description_pending=pending,
                readme_budget_seconds=480, failures=failures, completed_readme_current=current)
        self.assertEqual(pending, {(cve, name): row})
        self.assertEqual(processed, set())
        self.assertEqual(current, [])

    def test_pending_replay_budget_does_not_change_unattempted_timestamp(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        cve, name = "CVE-2022-25638", "researcher/pending-replay"
        row = {"cve": cve, "repository": name, "revision": "a" * 40,
               "last_replayed_at": "2026-12-12T07:00:00+00:00"}
        pending = {(cve, name): row.copy()}
        failures, current = [], []
        with patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json",
                             side_effect=update_cves.ReadmeBudgetExhausted("replay deferred")) as fetch, \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=end.isoformat(), description_pending=pending,
                readme_budget_seconds=480, failures=failures,
                completed_readme_current=current)
        fetch.assert_called_once()
        self.assertIsNotNone(fetch.call_args.kwargs["deadline"])
        self.assertEqual(failures, [])
        self.assertEqual(pending[(cve, name)], row)
        self.assertEqual(current, [end])

    def test_processed_description_only_overlap_does_not_reopen_current_hour(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        cve, name = "CVE-2022-25638", "researcher/description-only"
        pushed = "2026-12-13T07:30:00Z"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": None, "pushedAt": pushed}
        processed = {f"{name}|{pushed}"}
        pending = {(cve, name): {"cve": cve, "repository": name, "revision": "a" * 40}}
        current, failures = [], []
        with patch.object(update_cves, "search_readme_window", return_value=[repo]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    set(), {}, {}, {}, {}, {name})), \
                patch.object(update_cves, "http_json") as replay, \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                readme_processed=processed, description_pending=pending,
                readme_budget_seconds=480, failures=failures, completed_readme_current=current)
        replay.assert_not_called()
        self.assertEqual(current, [end])
        self.assertEqual(processed, {f"{name}|{pushed}"})
        self.assertEqual(failures, [])

    def test_description_replay_does_not_consume_backlog_candidate_cap(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        cve, replay_name = "CVE-2022-25638", "a/replay"
        pushed = "2026-12-13T07:30:00Z"
        replay = {"nameWithOwner": replay_name, "url": f"https://github.com/{replay_name}",
                  "description": None, "pushedAt": pushed}
        backlog = [{"nameWithOwner": f"z/backlog-{n}",
                    "url": f"https://github.com/z/backlog-{n}",
                    "description": None, "pushedAt": "2026-12-13T04:30:00Z"}
                   for n in range(2)]
        def search(_client, start, _end, _deadline):
            return [replay] if start.hour == 5 else backlog
        def defer(names):
            return set(), {}, {}, {}, {}, set(names)
        processed = {f"{replay_name}|{pushed}"}
        pending = {(cve, replay_name): {"cve": cve, "repository": replay_name,
                                        "revision": "a" * 40}}
        with patch.object(update_cves, "README_BACKLOG_CANDIDATE_LIMIT", 2), \
                patch.object(update_cves, "search_readme_window", side_effect=search), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", side_effect=defer) as hydrate, \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=4)).isoformat(),
                readme_processed=processed, description_pending=pending,
                readme_budget_seconds=480)
        selected = {name for call in hydrate.call_args_list for name in call.args[0]}
        self.assertEqual(selected, {replay_name, "z/backlog-0", "z/backlog-1"})

    def test_replay_priority_compares_timezone_aware_instants(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        cve = "CVE-2022-25638"
        rows = [(f"owner/early-{n:02d}", "2026-12-12T05:00:00+00:00") for n in range(15)]
        rows += [("owner/offset", "2026-12-12T08:00:00+02:00"),
                 ("owner/utc", "2026-12-12T07:00:00+00:00")]
        pending = {(cve, name): {"cve": cve, "repository": name,
                                 "revision": "a" * 40, "last_replayed_at": stamp}
                   for name, stamp in rows}
        with patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json",
                             side_effect=update_cves.ReadmeBudgetExhausted("replay deferred")) as replay, \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=end.isoformat(), description_pending=pending,
                readme_budget_seconds=480, failures=[])
        query = replay.call_args.kwargs["data"]["query"]
        self.assertIn('name: "offset"', query)
        self.assertNotIn('name: "utc"', query)

    def test_blocked_search_does_not_start_pending_tree_replay(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        name = "researcher/old-collection"
        progress = {name: {"revision": "a" * 40, "trees": {"b" * 40: False}}}
        failures, current = [], []
        with patch.object(update_cves, "search_readme_window",
                          side_effect=update_cves.GitHubRateLimitError("quota exhausted")), \
                patch.object(update_cves, "http_json") as replay, \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                readme_tree_progress=progress, readme_budget_seconds=480,
                failures=failures, completed_readme_current=current)
        replay.assert_not_called()
        self.assertEqual(progress, {name: {"revision": "a" * 40, "trees": {"b" * 40: False}}})
        self.assertEqual(current, [])
        self.assertTrue(failures)

    def test_invalid_replay_alias_does_not_starve_healthy_tree(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        bad, good = "a/bad", "z/good"
        revision = "a" * 40
        repo = {"nameWithOwner": good, "url": f"https://github.com/{good}",
                "description": None, "pushedAt": "2026-12-13T04:30:00Z",
                "defaultBranchRef": {"target": {"oid": revision}}}
        cases = (
            (None, [{"type": "INTERNAL", "path": ["repo0", "defaultBranchRef", "target"],
                     "message": "alias unavailable"}], "alias unavailable"),
            ({"nameWithOwner": bad, "description": None}, [], "replay is invalid"),
        )
        for bad_repo, errors, expected in cases:
            with self.subTest(expected=expected):
                progress = {name: {"revision": revision, "trees": {"b" * 40: False}}
                            for name in (bad, good)}
                payload = {"data": {"repo0": bad_repo, "repo1": repo,
                                    "rateLimit": {"remaining": 100}}, "errors": errors}
                failures, current = [], []
                def scan(row, _headers, **kwargs):
                    self.assertEqual(row["nameWithOwner"], good)
                    kwargs["progress"].pop(good)
                    return set()
                with patch.object(update_cves, "search_readme_window", return_value=[]), \
                        patch.object(update_cves, "http_json", return_value=payload), \
                        patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                            {good}, {good: "CVE-2022-25638 PoC"},
                            {good: [{"name": "CVE-2022-25638", "type": "tree"}]}, {good: revision}, {})), \
                        patch.object(update_cves, "readme_nested_source_cves", side_effect=scan) as tree_scan, \
                        patch.object(update_cves, "attach_source_artifacts"), \
                        patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                        patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
                    update_cves.discover_github_pocs(
                        "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                        include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                        readme_tree_progress=progress, readme_budget_seconds=480,
                        failures=failures, completed_readme_current=current)
                tree_scan.assert_called_once()
                self.assertIn(bad, progress)
                self.assertNotIn(good, progress)
                self.assertEqual(len(failures), 1)
                self.assertIn(bad, failures[0])
                self.assertIn(expected, failures[0])
                self.assertEqual(current, [])

    def test_partial_replay_omission_is_local_but_global_limit_is_not(self):
        aliases = {"repo0", "repo1"}
        payload = {"data": {"repo1": {"nameWithOwner": "z/good"},
                            "rateLimit": {"remaining": 100}}}
        rows, errors = update_cves.github_repository_data(payload, aliases, allow_partial=True)
        self.assertEqual(rows["repo1"]["nameWithOwner"], "z/good")
        self.assertIn("repo0", errors)
        payload["errors"] = [{"type": "INTERNAL", "path": ["repo0", "defaultBranchRef"],
                              "message": "specific alias failure"}]
        _, errors = update_cves.github_repository_data(payload, aliases, allow_partial=True)
        self.assertEqual(errors["repo0"], "specific alias failure")
        payload["errors"] = [
            {"type": "INTERNAL", "path": ["repo0"], "message": "alias unavailable"},
            {"type": "RATE_LIMITED", "message": "quota exhausted"},
        ]
        with self.assertRaises(update_cves.GitHubRateLimitError):
            update_cves.github_repository_data(payload, aliases, allow_partial=True)
        payload["errors"] = [None]
        payload["data"]["rateLimit"]["remaining"] = 0
        with self.assertRaises(update_cves.GitHubRateLimitError):
            update_cves.github_repository_data(payload, aliases, allow_partial=True)
        payload["data"]["rateLimit"] = {}
        payload["errors"] = [None, {"type": "RATE_LIMITED", "message": "quota exhausted"}]
        with self.assertRaisesRegex(update_cves.GitHubRateLimitError, "quota exhausted"):
            update_cves.github_repository_data(payload, aliases, allow_partial=True)

    def test_renamed_description_replay_migrates_pending_pair(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        old, new, cve = "researcher/old", "researcher/new", "CVE-2022-25638"
        old_row = {"cve": cve, "repository": old, "revision": "a" * 40,
                   "last_replayed_at": "2026-12-12T08:00:00+02:00"}
        current_row = {"cve": cve, "repository": new, "revision": "b" * 40,
                       "last_replayed_at": "2026-12-12T07:00:00+00:00", "reason": "canonical row"}
        pending = {(cve, old): old_row, (cve, new): current_row}
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "description_pending": list(pending.values())}))
        self.assertEqual(len(update_cves.load_discovery_state()["description_pending"]), 2)
        repo = {"nameWithOwner": new, "url": f"https://github.com/{new}",
                "description": None, "pushedAt": "2026-12-13T04:30:00Z"}
        payload = {"data": {"repo0": repo, "repo1": repo, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json", return_value=payload), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    set(), {}, {}, {}, {}, {new})), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                description_pending=pending, readme_budget_seconds=480)
        self.assertNotIn((cve, old), pending)
        self.assertEqual(pending[(cve, new)]["repository"], new)
        self.assertEqual(pending[(cve, new)]["revision"], "b" * 40)
        self.assertEqual(pending[(cve, new)]["reason"], "canonical row")
        self.assertEqual(pending[(cve, new)]["last_replayed_at"], current_row["last_replayed_at"])

        later_old = {**old_row, "last_replayed_at": "2026-12-12T10:00:00+02:00"}
        pending = {(cve, old): later_old, (cve, new): current_row.copy()}
        with patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json", return_value=payload), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    set(), {}, {}, {}, {}, {new})), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                description_pending=pending, readme_budget_seconds=480)
        self.assertEqual(pending[(cve, new)]["revision"], "b" * 40)
        self.assertEqual(pending[(cve, new)]["last_replayed_at"], "2026-12-12T08:00:00+00:00")

    def test_renamed_replay_to_blacklisted_repository_clears_stale_work(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        old, new, cve = "researcher/old", "researcher/blocked", "CVE-2022-25638"
        progress = {old: {"revision": "a" * 40, "trees": {"b" * 40: False}}}
        pending = {(cve, old): {"cve": cve, "repository": old, "revision": "a" * 40},
                   (cve, new): {"cve": cve, "repository": new, "revision": "b" * 40}}
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "description_pending": list(pending.values())}))
        self.assertEqual(len(update_cves.load_discovery_state()["description_pending"]), 2)
        repo = {"nameWithOwner": new, "url": f"https://github.com/{new}",
                "description": None, "pushedAt": "2026-12-13T04:30:00Z"}
        payload = {"data": {"repo0": repo, "rateLimit": {"remaining": 100}}}
        current = []
        with patch.object(update_cves, "load_blacklist", return_value={new}), \
                patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json", return_value=payload) as replay, \
                patch.object(update_cves.GitHubClient, "fetch_readmes") as hydrate, \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                description_pending=pending, readme_tree_progress=progress,
                readme_budget_seconds=480, completed_readme_current=current)
        hydrate.assert_not_called()
        self.assertIn('name: "old"', replay.call_args.kwargs["data"]["query"])
        self.assertNotIn('name: "blocked"', replay.call_args.kwargs["data"]["query"])
        self.assertEqual(progress, {})
        self.assertEqual(pending, {})
        self.assertEqual(current, [end])

    def test_later_readme_search_keeps_validated_topic_evidence(self):
        cve, name = "CVE-2026-1234", "owner/poc-0"
        topic_hit = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                     "description": None, "repositoryTopics": {"nodes": [
                         {"topic": {"name": "cve-2026-1234"}}, {"topic": {"name": "poc"}}]}}
        readme_hit = {key: value for key, value in topic_hit.items() if key != "repositoryTopics"}
        def search(_client, terms):
            if "in:name,description,topics" in terms:
                return [topic_hit]
            if "poc in:readme" in terms:
                return [readme_hit]
            return []
        with patch.object(update_cves, "search_without_range", side_effect=search), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {}, {name: [{"name": "exploit.py", "type": "blob"}]},
                    {name: "a" * 40}, {})), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter={cve})
        self.assertEqual(found[cve], [f"https://github.com/{name}"])

    def test_description_overlap_keeps_topics_before_candidate_deduplication(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        cve, name = "CVE-2022-25638", "owner/project"
        topic_hit = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                     "description": cve, "pushedAt": "2026-12-12T20:00:00Z",
                     "repositoryTopics": {"nodes": [{"topic": {"name": "poc"}}]}}
        later_hit = {key: value for key, value in topic_hit.items() if key != "repositoryTopics"}
        calls = []
        def search(_client, _terms, _qualifier, _start, _end):
            calls.append(1)
            return [topic_hit] if len(calls) == 1 else [later_hit]
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {}, {name: [{"name": f"{cve}-poc.py", "type": "blob"}]},
                    {name: "a" * 40}, {})), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.source_artifacts, "approved_artifact_links",
                             return_value=[f"https://github.com/{name}/blob/{'a' * 40}/{cve}-poc.py"]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_descriptions=True, description_window_end=end,
                description_checkpoint=(end - timedelta(hours=36)).isoformat(),
                description_processed=set())
        self.assertEqual(len(calls), 2)
        self.assertEqual(found[cve],
                         [f"https://github.com/{name}/blob/{'a' * 40}/{cve}-poc.py"])

    def test_saved_tree_progress_replays_after_repository_leaves_search(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        name, cve = "researcher/old-collection", "CVE-2022-25638"
        revision = "a" * 40
        progress = {name: {"revision": revision, "trees": {"b" * 40: False}}}
        state = {"readme": (end - timedelta(hours=1)).isoformat(),
                 "readme_current": end.isoformat(), "readme_tree_progress": progress}
        self.assertFalse(update_cves.readme_coverage_is_contiguous(state))
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": None,
                "pushedAt": "2026-12-13T04:30:00Z",
                "defaultBranchRef": {"target": {"oid": revision}}}
        payload = {"data": {"repo0": repo, "rateLimit": {"remaining": 100}}}
        current, processed = [], set()

        def scan(row, _headers, **kwargs):
            self.assertEqual(row["nameWithOwner"], name)
            kwargs["progress"].pop(name)
            return {cve}

        with patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json", return_value=payload) as replay, \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve} in {cve}/exploit.py"},
                    {name: [{"name": cve, "type": "tree"}]}, {name: revision}, {})), \
                patch.object(update_cves, "readme_nested_source_cves", side_effect=scan) as tree_scan, \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                readme_processed=processed, readme_tree_progress=progress,
                readme_budget_seconds=480, completed_readme_current=current)
        replay.assert_called_once()
        tree_scan.assert_called_once()
        self.assertEqual(processed, {f"{name}|{repo['pushedAt']}"})
        self.assertEqual(current, [end])
        self.assertEqual(progress, {})
        self.assertTrue(update_cves.readme_coverage_is_contiguous(state))

    def test_completed_tree_scan_survives_later_classification_budget(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        name, cve, revision = "researcher/old-collection", "CVE-2022-25638", "b" * 40
        old_record = {"revision": "a" * 40, "trees": {"a" * 40: False}}
        completed_record = {"revision": revision, "trees": {"b" * 40: True}}
        progress, processed = {name: old_record}, set()
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": None, "pushedAt": "2026-12-13T04:30:00Z"}
        payload = {"data": {"repo0": repo, "rateLimit": {"remaining": 100}}}
        clock = [0.0]
        def scan(_repo, _headers, **kwargs):
            self.assertTrue(kwargs["keep_progress"])
            kwargs["progress"][name] = completed_record
            return {cve}
        def classify(*_args):
            clock[0] = 1000.0
            return {cve}
        with patch.object(update_cves.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json", return_value=payload), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve} in {cve}/exploit.py"},
                    {name: [{"name": cve, "type": "tree"}]}, {name: revision}, {})), \
                patch.object(update_cves, "readme_nested_source_cves", side_effect=scan), \
                patch.object(update_cves, "readme_old_cve_candidates", return_value={cve}), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves, "qualifying_repo_cves", side_effect=classify), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            current, failures = [], []
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                readme_processed=processed, readme_tree_progress=progress,
                readme_budget_seconds=480, failures=failures, completed_readme_current=current)
        self.assertEqual(current, [])
        self.assertEqual(progress, {name: completed_record})
        self.assertEqual(processed, set())

        clock[0] = 0.0
        with patch.object(update_cves.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json", return_value=payload), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve} in {cve}/exploit.py"},
                    {name: [{"name": cve, "type": "tree"}]}, {name: revision}, {})), \
                patch.object(update_cves, "readme_nested_source_cves", side_effect=scan), \
                patch.object(update_cves, "readme_old_cve_candidates", return_value={cve}), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves, "qualifying_repo_cves", return_value={cve}), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            current = []
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end, readme_checkpoint=end.isoformat(),
                readme_processed=processed, readme_tree_progress=progress,
                readme_budget_seconds=480, completed_readme_current=current)
        self.assertEqual(progress, {})
        self.assertEqual(current, [end])
        self.assertEqual(processed, {f"{name}|{repo['pushedAt']}"})

    def test_renamed_replay_preserves_tree_progress_until_new_name_is_scanned(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        old, new, cve = "researcher/old-collection", "researcher/new-collection", "CVE-2022-25638"
        revision = "a" * 40
        record = {"revision": revision, "trees": {"b" * 40: False}}
        progress = {old: record}
        repo = {"nameWithOwner": new, "url": f"https://github.com/{new}",
                "description": None, "pushedAt": "2026-12-13T04:30:00Z",
                "defaultBranchRef": {"target": {"oid": revision}}}
        payload = {"data": {"repo0": repo, "rateLimit": {"remaining": 100}}}
        current, processed = [], set()

        with patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json", return_value=payload), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    set(), {}, {}, {}, {}, {new})), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                readme_processed=processed, readme_tree_progress=progress,
                readme_budget_seconds=480, completed_readme_current=current)
        self.assertEqual(progress, {new: record})
        self.assertEqual(current, [])
        self.assertEqual(processed, set())

        def scan(row, _headers, **kwargs):
            self.assertEqual(row["nameWithOwner"], new)
            self.assertEqual(kwargs["progress"][new], record)
            kwargs["progress"].pop(new)
            return {cve}

        with patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json", return_value=payload), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {new}, {new: f"Proof of concept for {cve} in {cve}/exploit.py"},
                    {new: [{"name": cve, "type": "tree"}]}, {new: revision}, {})), \
                patch.object(update_cves, "readme_nested_source_cves", side_effect=scan), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                readme_processed=processed, readme_tree_progress=progress,
                readme_budget_seconds=480, completed_readme_current=current)
        self.assertEqual(progress, {})
        self.assertEqual(processed, {f"{new}|{repo['pushedAt']}"})
        self.assertEqual(current, [end])

    def test_invalid_replay_metadata_keeps_progress_and_current_incomplete(self):
        end = datetime(2026, 12, 13, 8, tzinfo=timezone.utc)
        name = "researcher/old-collection"
        progress = {name: {"revision": "a" * 40, "trees": {"b" * 40: False}}}
        repo = {"nameWithOwner": name, "description": None,
                "pushedAt": "2026-12-13T04:30:00Z"}
        payload = {"data": {"repo0": repo, "rateLimit": {"remaining": 100}}}
        failures, current = [], []
        with patch.object(update_cves, "search_readme_window", return_value=[]), \
                patch.object(update_cves, "http_json", return_value=payload), \
                patch.object(update_cves.GitHubClient, "fetch_readmes") as hydrate, \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                readme_tree_progress=progress, readme_budget_seconds=480,
                failures=failures, completed_readme_current=current)
        hydrate.assert_not_called()
        self.assertEqual(len(failures), 1)
        self.assertIn("replay is invalid", failures[0])
        self.assertEqual(current, [])
        self.assertIn(name, progress)

    def test_timestamp_search_uses_utc_seconds(self):
        start = datetime(2026, 12, 13, 6, 5, 6, 123456,
                         tzinfo=timezone(timedelta(hours=2)))
        end = start + timedelta(minutes=5)
        self.assertEqual(
            update_cves.build_search_query("CVE- in:readme", "pushed", start, end),
            "CVE- in:readme is:public fork:false "
            "pushed:2026-12-13T04:05:06Z..2026-12-13T04:10:06Z",
        )

    def test_readme_backlog_scans_three_old_hours_and_current_hour(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        checkpoint = end - timedelta(days=1)
        calls, completed, current = [], [], []

        def search(_client, terms, qualifier, start, stop):
            calls.append((terms, qualifier, start, stop))
            return []

        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=checkpoint.isoformat(), completed_readme=completed,
                completed_readme_current=current)
        self.assertEqual(completed, [checkpoint + timedelta(hours=offset) for offset in (1, 2, 3)])
        self.assertEqual(current, [end])
        self.assertEqual(len(calls), 37)
        self.assertEqual(calls[0][2], end - timedelta(hours=3))
        self.assertEqual(calls[-1][3], checkpoint + timedelta(hours=3, seconds=-1))
        self.assertTrue(all(0 <= (stop - start).total_seconds() < 600
                            for _, _, start, stop in calls))

    def test_readme_partial_bucket_stops_checkpoint_at_earliest_failure(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        checkpoint = end - timedelta(hours=5)
        repo = {"nameWithOwner": "researcher/partial", "url": "https://github.com/researcher/partial"}
        calls, failures, completed, current = [], [], [], []

        def search(_client, terms, qualifier, start, stop):
            calls.append((start, stop))
            if start == checkpoint + timedelta(hours=1, minutes=30):
                yield repo
                raise RuntimeError("README slice unavailable")

        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {repo["nameWithOwner"]}, {}, {repo["nameWithOwner"]: []})):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=checkpoint.isoformat(), failures=failures,
                completed_readme=completed, completed_readme_current=current)
        self.assertEqual(completed, [checkpoint + timedelta(hours=1)])
        self.assertEqual(current, [end])
        self.assertEqual(len(failures), 1)
        self.assertEqual(len(calls), 29)

    def test_first_readme_failure_keeps_prior_day_for_retry(self):
        checkpoints = []

        def discovery(_token, **kwargs):
            checkpoints.append((kwargs["readme_checkpoint"], kwargs["readme_window_end"]))
            kwargs["completed_created"].append(kwargs["created_window_end"])
            kwargs["completed_pushed"].append(kwargs["pushed_window_end"])
            kwargs["completed_years"].update(kwargs["years"])
            kwargs["searched_ends"].update({year: kwargs["window_end"] for year in kwargs["years"]})
            if len(checkpoints) == 2:
                kwargs["completed_readme"].append(kwargs["readme_window_end"])
                kwargs["completed_readme_current"].append(kwargs["readme_window_end"])
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=discovery):
            self.assertEqual(self.main(), 1)
            saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
            self.assertNotIn("readme", saved)
            self.assertEqual(saved["readme_retry_from"], checkpoints[0][0])
            self.assertEqual(datetime.fromisoformat(checkpoints[0][0]),
                             checkpoints[0][1] - timedelta(days=1))
            self.assertEqual(self.main(), 0)
        self.assertEqual(checkpoints[1][0], checkpoints[0][0])
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertIn("readme", saved)
        self.assertNotIn("readme_retry_from", saved)

    def test_first_readme_run_can_complete_current_hour_with_backlog_remaining(self):
        checkpoints = []

        def discovery(_token, **kwargs):
            end = kwargs["readme_window_end"]
            checkpoints.append((kwargs["readme_checkpoint"], end))
            kwargs["completed_created"].append(kwargs["created_window_end"])
            kwargs["completed_pushed"].append(kwargs["pushed_window_end"])
            kwargs["completed_years"].update(kwargs["years"])
            kwargs["searched_ends"].update({year: kwargs["window_end"] for year in kwargs["years"]})
            kwargs["completed_readme"].extend([end - timedelta(hours=23),
                                                  end - timedelta(hours=22),
                                                  end - timedelta(hours=21)])
            kwargs["completed_readme_current"].append(end)
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=discovery):
            self.assertEqual(self.main(), 0)
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertEqual(datetime.fromisoformat(checkpoints[0][0]),
                         checkpoints[0][1] - timedelta(days=1))
        self.assertEqual(saved["readme"], (checkpoints[0][1] - timedelta(hours=21)).isoformat())
        self.assertEqual(saved["readme_current"], checkpoints[0][1].isoformat())
        self.assertLess(datetime.fromisoformat(saved["readme"]),
                        datetime.fromisoformat(saved["readme_current"]))

    def test_readme_only_run_does_not_claim_other_discovery_lanes(self):
        def discovery(_token, **kwargs):
            self.assertEqual(kwargs["years"], [])
            self.assertFalse(kwargs["include_created"])
            self.assertFalse(kwargs["include_pushed_names"])
            self.assertTrue(kwargs["include_readmes"])
            kwargs["completed_readme"].append(kwargs["readme_window_end"])
            kwargs["completed_readme_current"].append(kwargs["readme_window_end"])
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=discovery):
            self.assertEqual(self.main(readme_only=True), 0)
        state = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertIn("readme", state)
        self.assertIn("readme_current", state)
        self.assertNotIn("created", state)
        self.assertNotIn("pushed", state)
        self.assertNotIn("description", state)

    def test_readme_only_saves_progress_while_backlog_is_incomplete(self):
        key = "researcher/a-lab|2026-12-13T06:00:00Z"
        expired = "researcher/a-lab|2026-12-13T05:59:59Z"

        def discovery(_token, **kwargs):
            kwargs["readme_processed"].update([expired, key])
            kwargs["completed_readme_current"].append(kwargs["readme_window_end"])
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=discovery), \
                patch.object(update_cves, "datetime", wraps=datetime) as utc_clock:
            utc_clock.now.return_value = datetime(2026, 12, 14, 9, tzinfo=timezone.utc)
            self.assertEqual(self.main(readme_only=True), 0)
        state = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertNotIn("readme", state)
        self.assertIn("readme_retry_from", state)
        self.assertEqual(state["readme_processed"], [key])

    def test_failed_readme_run_persists_tree_checkpoint_for_next_run(self):
        marker = "2026-12-12T07:00:00Z"
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({
            "years": {}, "pending": {}, "refreshed": marker,
        }))
        record = {"revision": "a" * 40, "trees": {"b" * 40: False},
                  "active": {"root": "c" * 40, "pending": ["d" * 40], "visited": ["c" * 40]}}

        def interrupted(_token, **kwargs):
            kwargs["readme_tree_progress"]["researcher/cve-collection"] = record
            kwargs["failures"].append("Repository evidence interrupted")
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=interrupted):
            self.assertEqual(self.main(readme_only=True), 1)
        saved = update_cves.load_discovery_state()
        self.assertEqual(saved["readme_tree_progress"], {"researcher/cve-collection": record})
        self.assertEqual(saved["refreshed"], marker)

        def resumed(_token, **kwargs):
            self.assertEqual(kwargs["readme_tree_progress"], saved["readme_tree_progress"])
            kwargs["readme_tree_progress"].clear()
            kwargs["completed_readme"].append(kwargs["readme_window_end"])
            kwargs["completed_readme_current"].append(kwargs["readme_window_end"])
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=resumed):
            self.assertEqual(self.main(readme_only=True), 0)
        recovered = update_cves.load_discovery_state()
        self.assertNotIn("readme_tree_progress", recovered)
        self.assertEqual(recovered["refreshed"], marker)

    def test_readme_current_window_hydration_failure_is_not_completed(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        checkpoint = end - timedelta(days=1)
        repo = {"nameWithOwner": "researcher/current", "url": "https://github.com/researcher/current"}
        calls, failures, completed, current = [], [], [], []

        def search(_client, _terms, _qualifier, _start, _stop):
            calls.append(1)
            return [repo] if len(calls) == 1 else []

        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", side_effect=RuntimeError("hydration failed")):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=checkpoint.isoformat(), failures=failures,
                completed_readme=completed, completed_readme_current=current)
        self.assertEqual(completed, [checkpoint + timedelta(hours=offset) for offset in (1, 2, 3)])
        self.assertEqual(current, [])
        self.assertEqual(len(failures), 1)

    def test_hourly_readme_split_retries_more_than_thousand_results(self):
        start = datetime(2026, 12, 13, 6, tzinfo=timezone.utc)
        end = start + timedelta(minutes=4)

        def pages(_client, _terms, _qualifier, low, high):
            if (high - low).total_seconds() > 120:
                raise update_cves.IncompleteSearch("more than 1000", 1001)
            yield {"nameWithOwner": f"researcher/poc-{low.minute}"}

        with patch.object(update_cves, "search_range_pages", side_effect=pages):
            found = list(update_cves.search_range(update_cves.GitHubClient("token"),
                                                  "CVE- in:readme", "pushed", start, end))
        self.assertEqual(len(found), 2)

    def test_readme_slices_retry_moving_search_count(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        calls, completed, current = [], [], []

        def search(_client, _terms, _qualifier, low, high):
            calls.append((low, high))
            if (high - low).total_seconds() > 300:
                raise update_cves.IncompleteSearch("search count changed", 130)
            return []

        with patch.object(update_cves, "search_range_pages", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=end,
                readme_checkpoint=(end - timedelta(hours=1)).isoformat(),
                completed_readme=completed, completed_readme_current=current)
        self.assertEqual(completed, [end])
        self.assertEqual(current, [end])
        first = end - timedelta(hours=3)
        self.assertEqual(calls[:3], [
            (first, first + timedelta(minutes=10, seconds=-1)),
            (first + timedelta(minutes=5), first + timedelta(minutes=10, seconds=-1)),
            (first, first + timedelta(minutes=5, seconds=-1)),
        ])

    def test_readme_slice_budget_stops_before_another_request(self):
        start = datetime(2026, 12, 13, 6, tzinfo=timezone.utc)
        with patch.object(update_cves.time, "monotonic", side_effect=[0, 2]), \
                patch.object(update_cves, "search_range", return_value=[]) as search:
            with self.assertRaises(update_cves.ReadmeBudgetExhausted):
                list(update_cves.search_readme_window(
                    update_cves.GitHubClient("token"), start, start + timedelta(minutes=30), 1))
        self.assertEqual(search.call_count, 1)

    def test_created_name_lane_discovers_new_repo_for_old_cve_year(self):
        cve = "CVE-2019-13358"
        name = f"CVE-2019-9999/{cve}_PoC"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": f"OpenCats XXE PoC for {cve}"}
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        calls = []

        def search(client, terms, qualifier, start, stop):
            calls.append((terms, qualifier, start, stop))
            return [repo] if terms == "CVE- in:name" else []

        completed_years, completed_created = set(), []
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve}."},
                    {name: [{"name": "poc.py", "type": "blob"}]})):
            found = update_cves.discover_github_pocs("token", years=[2026, 2025], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=end.date(), include_created=True,
                created_window_end=end, completed_years=completed_years,
                completed_created=completed_created)
        self.assertEqual(found, {cve: [repo["url"]]})
        self.assertEqual(completed_years, {2025, 2026})
        self.assertEqual(completed_created, [end])
        self.assertEqual([call for call in calls if call[0] == "CVE- in:name"],
                         [("CVE- in:name", "created", end - timedelta(days=1), end)])

    def test_pushed_name_lane_filters_old_basename_cves_before_hydration(self):
        cve = "CVE-2019-13358"
        old_name = f"researcher/{cve}_PoC"
        other_names = ["CVE-2019-9999/unrelated", "researcher/CVE-2026-1234-PoC",
                       "researcher/CVE-2019-01234-PoC"]
        repos = [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                  "description": f"PoC for {cve}", "pushedAt": "2026-12-13T06:00:00Z"}
                 for name in [old_name, *other_names]]
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        calls, hydrated = [], []

        def search(client, terms, qualifier, start, stop):
            calls.append((terms, qualifier, start, stop))
            return repos if terms == "CVE- in:name" else []

        def readmes(client, batch):
            hydrated.extend(batch)
            return set(batch), {name: f"Proof of concept for {cve}." for name in batch}, {
                name: [{"name": "poc.py", "type": "blob"}] for name in batch}

        completed_pushed = []
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            found = update_cves.discover_github_pocs("token", years=[2026, 2025], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=end.date(), include_pushed_names=True,
                pushed_window_end=end, completed_pushed=completed_pushed)
        self.assertEqual(found, {cve: [f"https://github.com/{old_name}"]})
        self.assertEqual(hydrated, [old_name])
        self.assertEqual(completed_pushed, [end])
        self.assertEqual([call for call in calls if call[0] == "CVE- in:name"],
                         [("CVE- in:name", "pushed", end - timedelta(days=1), end)])

    def test_pushed_name_lane_partial_search_preserves_checkpoint_and_recent_year(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        name = "researcher/CVE-2019-13358-PoC"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": "PoC for CVE-2019-13358", "pushedAt": "2026-12-13T06:00:00Z"}

        def search(client, terms, qualifier, start, stop):
            if terms == "CVE- in:name":
                yield repo
                raise update_cves.IncompleteSearch("GitHub search returned only 1 of 2 repositories", 2)

        failures, completed_years, completed_pushed = [], set(), []
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: "Proof of concept for CVE-2019-13358."},
                    {name: [{"name": "poc.py", "type": "blob"}]})):
            update_cves.discover_github_pocs("token", years=[2026, 2025], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=end.date(), include_pushed_names=True,
                pushed_window_end=end, failures=failures, completed_years=completed_years,
                completed_pushed=completed_pushed)
        self.assertEqual(completed_years, {2025, 2026})
        self.assertEqual(completed_pushed, [])
        self.assertEqual(len(failures), 1)

    def test_pushed_name_lane_candidate_cap_resumes_unfinished_window(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        names = ["researcher/CVE-2019-13358-PoC", "researcher/CVE-2021-41773-PoC"]
        repos = [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                  "description": f"PoC for {name.split('/')[-1]}",
                  "pushedAt": f"2026-12-13T0{index + 5}:00:00Z"}
                 for index, name in enumerate(names)]
        processed, completed_runs, hydrated = set(), [], []

        def readmes(client, batch):
            hydrated.extend(batch)
            return set(batch), {name: f"Proof of concept for {name.split('/')[-1]}." for name in batch}, {
                name: [{"name": "poc.py", "type": "blob"}] for name in batch}

        with patch.object(update_cves, "PUSHED_NAME_CANDIDATE_LIMIT", 1), \
                patch.object(update_cves, "search_range", side_effect=lambda client, terms, *args:
                             repos if terms == "CVE- in:name" else []), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            for attempt in range(3):
                completed_pushed = []
                update_cves.discover_github_pocs("token", years=[], lookback_days=1,
                    backfill=False, cve_filter=set(), window_end=end.date(), include_pushed_names=True,
                    pushed_window_end=end, pushed_processed=processed, completed_pushed=completed_pushed)
                completed_runs.append(completed_pushed)
                if attempt == 0:
                    self.assertEqual(len(processed), 1)
                    self.assertEqual(completed_pushed, [])
        self.assertEqual(hydrated, names)
        self.assertEqual(len(processed), 2)
        self.assertEqual(completed_runs, [[], [end], [end]])

    def test_description_candidate_cap_does_not_repeat_on_third_overlap(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        names = ["researcher/a-lab", "researcher/b-lab"]
        repos = [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                  "description": "CVE-2022-0847 proof of concept",
                  "pushedAt": f"2026-12-13T0{index + 5}:00:00Z",
                  "defaultBranchRef": {"target": {"oid": "a" * 40}}}
                 for index, name in enumerate(names)]
        processed, completed_runs, hydrated = set(), [], []

        def readmes(_client, batch):
            hydrated.extend(batch)
            return set(batch), {name: "Research notes" for name in batch}, {
                name: [{"name": "CVE-2022-0847", "type": "tree"}] for name in batch}

        with patch.object(update_cves, "DESCRIPTION_CANDIDATE_LIMIT", 1), \
                patch.object(update_cves, "search_range", return_value=repos), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            for _ in range(3):
                completed = []
                update_cves.discover_github_pocs(
                    "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                    include_descriptions=True, description_window_end=end,
                    description_processed=processed, completed_description=completed)
                completed_runs.append(completed)
        self.assertEqual(hydrated, names)
        self.assertEqual(len(processed), 2)
        self.assertEqual(completed_runs, [[], [end], [end]])

    def test_overlap_progress_expires_only_before_search_floor(self):
        floor = datetime(2026, 12, 12, 7, tzinfo=timezone.utc)
        old = "researcher/old|2026-12-12T06:59:59Z"
        boundary = "researcher/boundary|2026-12-12T07:00:00Z"
        recent = "researcher/recent|2026-12-13T06:00:00Z"
        self.assertEqual(update_cves.filter_recent_repository_progress(
            {old, boundary, recent, "researcher/invalid|not-a-date"}, floor),
            {boundary, recent})

    def test_pushed_backlog_cap_still_hydrates_recent_names(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        previous = end - timedelta(days=4)
        backlog = [f"researcher/CVE-2019-13{number:03d}-PoC" for number in range(3)]
        recent = "researcher/CVE-2021-41773-PoC"

        def repo(name, pushed_at):
            return {"nameWithOwner": name, "url": f"https://github.com/{name}",
                    "description": f"PoC for {name.split('/')[-1]}", "pushedAt": pushed_at}

        old_repos = [repo(name, f"2026-12-09T0{index}:00:00Z") for index, name in enumerate(backlog)]
        new_repo = repo(recent, "2026-12-13T06:00:00Z")
        hydrated, processed, completed_pushed = [], set(), []

        def search(client, terms, qualifier, start, stop):
            if terms != "CVE- in:name":
                return []
            return old_repos if stop < end - timedelta(days=2) else [new_repo]

        def readmes(client, batch):
            hydrated.extend(batch)
            return set(batch), {name: f"Proof of concept for {name.split('/')[-1]}." for name in batch}, {
                name: [{"name": "poc.py", "type": "blob"}] for name in batch}

        with patch.object(update_cves, "PUSHED_NAME_CANDIDATE_LIMIT", 2), \
                patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            update_cves.discover_github_pocs("token", years=[], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=end.date(), include_pushed_names=True,
                pushed_window_end=end, pushed_checkpoint=previous.isoformat(),
                pushed_processed=processed, completed_pushed=completed_pushed)
        self.assertIn(recent, hydrated)
        self.assertEqual(len(hydrated), 2)
        self.assertEqual(len(processed), 2)
        self.assertEqual(completed_pushed, [])

    def test_pushed_name_lane_hydration_failure_preserves_its_checkpoint(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        name = "researcher/CVE-2019-13358-PoC"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "pushedAt": "2026-12-13T06:00:00Z"}
        failures, completed_years, completed_pushed = [], set(), []
        with patch.object(update_cves, "search_range", side_effect=lambda client, terms, *args:
                          [repo] if terms == "CVE- in:name" else []), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", side_effect=TimeoutError("README unavailable")):
            update_cves.discover_github_pocs("token", years=[2026], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=end.date(), include_pushed_names=True,
                pushed_window_end=end, failures=failures, completed_years=completed_years,
                completed_pushed=completed_pushed)
        self.assertEqual(completed_years, {2026})
        self.assertEqual(completed_pushed, [])
        self.assertIn("README unavailable", failures[0])

    def test_pushed_processed_success_survives_other_repo_failure(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        names = ["researcher/CVE-2019-13358-PoC", "researcher/CVE-2021-41773-PoC"]
        repos = [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                  "description": f"PoC for {name.split('/')[-1]}",
                  "pushedAt": "2026-12-13T06:00:00Z"} for name in names]
        processed, completed, failures = set(), [], []

        def attach(row, *_args, **_kwargs):
            if row["nameWithOwner"] == names[1]:
                raise RuntimeError("source unavailable")

        with patch.object(update_cves, "search_range", return_value=repos), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts", side_effect=attach), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    set(names), {name: f"Proof of concept for {name.split('/')[-1]}." for name in names},
                    {name: [{"name": "poc.py", "type": "blob"}] for name in names})):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_pushed_names=True, pushed_window_end=end,
                pushed_processed=processed, completed_pushed=completed, failures=failures)
        self.assertEqual(completed, [])
        self.assertEqual(processed, {f"{names[0].lower()}|{repos[0]['pushedAt']}"})
        self.assertIn("source unavailable", failures[0])

    def test_description_only_generic_downloader_is_not_queued(self):
        cve = "CVE-2022-0847"
        name = "researcher/generic-downloader"
        revision = "a" * 40
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": f"{cve} proof of concept downloader",
                "pushedAt": "2026-12-13T06:00:00Z",
                "defaultBranchRef": {"target": {"oid": revision}}}
        pending, processed, completed = {}, set(), []
        with patch.object(update_cves, "search_range", return_value=[repo]), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"{cve} proof of concept setup:\n```python\nimport requests\n```"},
                    {name: [{"name": "setup.py", "type": "blob"}]})):
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_descriptions=True, description_window_end=end,
                description_pending=pending, description_processed=processed,
                completed_description=completed)
        self.assertEqual(found, {})
        self.assertEqual(pending, {})
        self.assertEqual(completed, [end])
        self.assertEqual(processed, {f"{name}|{repo['pushedAt']}"})

    def test_description_readme_protocol_reproducer_is_queued_for_review(self):
        cve = "CVE-2015-3306"
        readme = ("### Exploiting ProFTPD 1.3.5\n"
                  "Vulnerability confirmed: CVE-2015-3306. The exploit was carried out manually:\n"
                  "```bash\nnc 10.0.0.1 21\nSITE CPFR /home/user/.ssh/id_rsa\n"
                  "SITE CPTO /var/tmp/id_rsa\n```\n")
        repo = {"nameWithOwner": "researcher/ftp-writeup", "readmeMd": {"text": readme},
                "root": {"entries": [{"name": "README.md", "type": "blob"}]}}
        with patch.object(update_cves.source_artifacts, "reviewed_cves", return_value=set()):
            self.assertTrue(update_cves.description_candidate_plausible(repo, cve))
        self.assertFalse(update_cves.readme_has_poc_snippet(readme, cve, repo["nameWithOwner"]))

    def test_description_plain_cve_mention_without_source_is_not_queued(self):
        repo = {"nameWithOwner": "researcher/security-lab",
                "readmeMd": {"text": "CVE-2022-42889 (Text4Shell)"},
                "root": {"entries": [{"name": "README.md", "type": "blob"},
                                      {"name": "CVE-2021-44228-Log4Shell", "type": "tree"}]}}
        with patch.object(update_cves.source_artifacts, "reviewed_cves", return_value=set()):
            self.assertFalse(update_cves.description_candidate_plausible(repo, "CVE-2022-42889"))
            self.assertTrue(update_cves.description_candidate_plausible(repo, "CVE-2021-44228"))

    def test_description_only_reviewed_nested_source_publishes_without_replay(self):
        cve = "CVE-2022-0847"
        name = "researcher/generic-research"
        revision = "b" * 40
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": f"Research for {cve}", "pushedAt": "2026-12-13T06:00:00Z",
                "repositoryTopics": {"nodes": [{"topic": {"name": "CVE-2026-1234"}}]},
                "defaultBranchRef": {"target": {"oid": revision}}}
        evidence = update_cves.source_artifacts.ArtifactEvidence(
            cve, name, "nested/exploit.c", revision, "c" * 64, "reviewed-source")

        def attach(row, *_args, **_kwargs):
            row["_source_artifacts"] = (evidence,)

        with patch.object(update_cves, "search_range", return_value=[repo]), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves",
                             return_value={cve, "CVE-2026-1234"}), \
                patch.object(update_cves, "attach_source_artifacts", side_effect=attach), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: "Research notes"}, {name: [{"name": "nested", "type": "tree"}]})):
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_descriptions=True, description_window_end=end)
        self.assertEqual(found, {cve: [evidence.url]})

    def test_description_first_failure_preserves_retry_boundary_and_primary_checkpoint(self):
        def primary(_token, **kwargs):
            kwargs["completed_created"].append(kwargs["created_window_end"])
            kwargs["completed_pushed"].append(kwargs["pushed_window_end"])
            kwargs["completed_years"].update(kwargs["years"])
            kwargs["searched_ends"].update({year: kwargs["window_end"] for year in kwargs["years"]})
            return {}

        def description(_token, **kwargs):
            kwargs["failures"].append("description search incomplete")
            return {}

        with patch.object(update_cves, "discover_github_pocs", side_effect=primary):
            result = self.main(description_discovery=description)
        state = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())
        self.assertEqual(result, 1)
        self.assertIn("created", state)
        self.assertIn("pushed", state)
        self.assertNotIn("description", state)
        self.assertIn("description_retry_from", state)

    def test_description_search_failure_preserves_checkpoint(self):
        cve = "CVE-2022-0847"
        name = "researcher/dirty-pipe-lab"
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": f"{cve} PoC", "pushedAt": "2026-12-13T06:00:00Z",
                "defaultBranchRef": {"target": {"oid": "d" * 40}}}

        def partial(*_args):
            yield repo
            raise update_cves.IncompleteSearch("missing one search row", 2)

        failures, completed = [], []
        with patch.object(update_cves, "search_range", side_effect=partial), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: "PoC for CVE-2022-0847"},
                    {name: [{"name": "poc.py", "type": "blob"}]})):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_descriptions=True, description_window_end=end,
                failures=failures, completed_description=completed)
        self.assertEqual(completed, [])
        self.assertEqual(len(failures), 1)

    def test_description_processed_success_survives_other_repo_failure(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        names = ["researcher/a-good-lab", "researcher/z-broken-lab"]
        repos = [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                  "description": "CVE-2022-0847 proof of concept",
                  "pushedAt": "2026-12-13T06:00:00Z",
                  "defaultBranchRef": {"target": {"oid": "a" * 40}}} for name in names]
        processed, pending, completed, failures = set(), {}, [], []

        def attach(row, *_args, **_kwargs):
            if row["nameWithOwner"] == names[1]:
                raise RuntimeError("source unavailable")

        with patch.object(update_cves, "search_range", return_value=repos), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts", side_effect=attach), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    set(names), {name: "Research notes" for name in names},
                    {name: [{"name": "CVE-2022-0847", "type": "tree"}] for name in names})):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_descriptions=True, description_window_end=end,
                description_processed=processed, description_pending=pending,
                completed_description=completed, failures=failures)
        self.assertEqual(completed, [])
        self.assertEqual(len(processed), 1)
        self.assertTrue(next(iter(processed)).startswith(names[0] + "|"))
        self.assertEqual(set(pending), {("CVE-2022-0847", names[0])})
        self.assertIn("source unavailable", failures[0])

    def test_description_pending_updates_exact_changed_head(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        name, cve = "researcher/generic-lab", "CVE-2022-0847"
        pending = {}
        for revision, pushed_at in (("a" * 40, "2026-12-13T05:00:00Z"),
                                    ("b" * 40, "2026-12-13T06:00:00Z")):
            repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                    "description": f"{cve} proof of concept", "pushedAt": pushed_at,
                    "defaultBranchRef": {"target": {"oid": revision}}}
            with patch.object(update_cves, "search_range", return_value=[repo]), \
                    patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                    patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                    patch.object(update_cves, "attach_source_artifacts"), \
                    patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                        {name}, {name: "Research notes"},
                        {name: [{"name": "CVE-2022-0847", "type": "tree"}]})):
                update_cves.discover_github_pocs(
                    "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                    include_descriptions=True, description_window_end=end,
                    description_pending=pending)
            self.assertEqual(pending[(cve, name)]["revision"], revision)
        self.assertEqual(len(pending), 1)

    def test_review_queue_over_previous_limit_retains_pairs_and_advances_both_lanes(self):
        name, revision = "researcher/generic-lab", "a" * 40
        first = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        second = first + timedelta(hours=1)
        description_cve, readme_cve = "CVE-2022-0847", "CVE-2022-25638"
        pending = {
            (f"CVE-2000-{number}", name): {
                "cve": f"CVE-2000-{number}", "repository": name, "revision": revision,
            }
            for number in range(1000, 2024)
        }
        original_pairs = set(pending)
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": f"{description_cve} proof of concept",
                "pushedAt": "2026-12-13T06:00:00Z",
                "defaultBranchRef": {"target": {"oid": revision}}}
        readme = "Research notes"
        roots = [{"name": description_cve, "type": "tree"}]

        def fetch_readmes(_client, batch):
            return set(batch), {name: readme}, {name: roots}

        with patch.object(update_cves, "search_range", return_value=[repo]), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves", return_value=set()), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", fetch_readmes):
            description_done, failures = [], []
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_descriptions=True, description_window_end=first,
                description_checkpoint=(first - timedelta(hours=1)).isoformat(),
                description_pending=pending, completed_description=description_done,
                failures=failures)
            self.assertEqual(found, {})
            self.assertEqual(failures, [])
            self.assertEqual(description_done, [first])
            self.assertEqual(len(pending), 1025)

            state = {"years": {}, "pending": {}, "description": first.isoformat(),
                     "description_pending": list(pending.values())}
            update_cves.write_discovery_state(state)
            state = update_cves.load_discovery_state()
            pending = {(row["cve"], row["repository"].lower()): row
                       for row in state["description_pending"]}

            repo["description"] = "Protocol research"
            repo["pushedAt"] = "2026-12-13T07:30:00Z"
            readme = (f"Proof of concept for {readme_cve}: "
                      f"experiments/{readme_cve}/reproducer.py")
            roots = [{"name": "experiments", "type": "tree"}]
            backlog_done, current_done, processed, failures = [], [], set(), []
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_readmes=True, readme_window_end=second,
                readme_checkpoint=first.isoformat(), readme_processed=processed,
                description_pending=pending, completed_readme=backlog_done,
                completed_readme_current=current_done, failures=failures)
            self.assertEqual(found, {})
            self.assertEqual(failures, [])
            self.assertEqual(backlog_done, [second])
            self.assertEqual(current_done, [second])
            self.assertEqual(processed, {f"{name}|{repo['pushedAt']}"})
            self.assertEqual(len(pending), 1026)
            expected_pairs = original_pairs | {(description_cve, name), (readme_cve, name)}
            self.assertEqual(set(pending), expected_pairs)

            state.update(readme=second.isoformat(), readme_current=second.isoformat(),
                         description_pending=list(pending.values()))
            update_cves.write_discovery_state(state)
            loaded = update_cves.load_discovery_state()
        self.assertEqual(len(loaded["description_pending"]), 1026)
        self.assertEqual({(row["cve"], row["repository"]) for row in loaded["description_pending"]},
                         expected_pairs)
        self.assertEqual(loaded["description"], first.isoformat())
        self.assertEqual(loaded["readme"], second.isoformat())

    def test_description_exclusion_is_not_queued(self):
        cve, name = "CVE-2022-0847", "researcher/defensive-lab"
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": f"{cve} proof of concept audit", "pushedAt": "2026-12-13T06:00:00Z",
                "defaultBranchRef": {"target": {"oid": "e" * 40}}}
        pending, completed = {(cve, name): {"cve": cve, "repository": name, "revision": "e" * 40}}, []
        with patch.object(update_cves, "search_range", return_value=[repo]), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.source_artifacts, "excluded_cves", return_value={cve}), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: "Defensive audit"},
                    {name: [{"name": "audit.py", "type": "blob"}]})):
            found = update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_descriptions=True, description_window_end=end,
                description_pending=pending, completed_description=completed)
        self.assertEqual(found, {})
        self.assertEqual(pending, {})
        self.assertEqual(completed, [end])

    def test_description_backlog_cap_reserves_recent_push(self):
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        names = [f"researcher/lab-{index}" for index in range(4)]
        repos = [{"nameWithOwner": name, "url": f"https://github.com/{name}",
                  "description": "CVE-2022-0847 proof of concept",
                  "pushedAt": "2026-12-09T06:00:00Z" if index < 3 else "2026-12-13T06:00:00Z",
                  "defaultBranchRef": {"target": {"oid": "f" * 40}}}
                 for index, name in enumerate(names)]
        hydrated, processed, completed = [], set(), []

        def readmes(_client, batch):
            hydrated.extend(batch)
            return set(batch), {name: "Research notes" for name in batch}, {
                name: [{"name": "CVE-2022-0847", "type": "tree"}] for name in batch}

        with patch.object(update_cves, "DESCRIPTION_CANDIDATE_LIMIT", 2), \
                patch.object(update_cves, "search_range", return_value=repos), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", readmes):
            update_cves.discover_github_pocs(
                "token", years=[], lookback_days=1, backfill=False, cve_filter=set(),
                include_descriptions=True, description_window_end=end,
                description_processed=processed, completed_description=completed)
        self.assertIn(names[3], hydrated)
        self.assertEqual(len(hydrated), 2)
        self.assertEqual(completed, [])
        self.assertEqual(len(processed), 2)

    def test_old_year_review_replays_after_created_window(self):
        cve = "CVE-2019-13358"
        name = f"researcher/{cve}-PoC"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": f"OpenCats XXE PoC for {cve}",
                "defaultBranchRef": {"target": {"oid": "a" * 40}}}
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        payload = {"data": {"repo0": repo, "rateLimit": {"remaining": 100}}}
        with patch.object(update_cves, "search_range", return_value=[]) as search, \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[
                    {"cve": cve, "repository": name}]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves", return_value={cve}), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[name]) as pending, \
                patch.object(update_cves, "http_json", return_value=payload) as fetch, \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve}."},
                    {name: [{"name": "poc.py", "type": "blob"}]})):
            found = update_cves.discover_github_pocs("token", years=[2026], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=end.date(), include_created=True,
                created_window_end=end, artifact_cache_write=False)
        self.assertEqual(found, {cve: [repo["url"]]})
        self.assertIn(cve, pending.call_args.kwargs["cves"])
        fetch.assert_called_once()
        self.assertEqual(len([call for call in search.call_args_list if call.args[1] == "CVE- in:name"]), 1)

    def test_created_name_lane_partial_search_keeps_its_checkpoint(self):
        cve = "CVE-2019-13358"
        name = f"researcher/{cve}-PoC"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": f"OpenCats XXE PoC for {cve}"}
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        previous = datetime(2026, 12, 9, 7, tzinfo=timezone.utc)
        windows = []

        def search(client, terms, qualifier, start, stop):
            if terms == "CVE- in:name":
                windows.append((start, stop))
                yield repo
                raise update_cves.IncompleteSearch("GitHub search returned only 1 of 2 repositories", 2)

        failures, completed_years, completed_created = [], set(), []
        with patch.object(update_cves, "search_range", side_effect=search), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve}."},
                    {name: [{"name": "poc.py", "type": "blob"}]})):
            found = update_cves.discover_github_pocs("token", years=[2026], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=end.date(), include_created=True,
                created_window_end=end, created_checkpoint=previous.isoformat(),
                failures=failures, completed_years=completed_years,
                completed_created=completed_created)
        self.assertEqual(found, {cve: [repo["url"]]})
        self.assertEqual(windows, [(previous - timedelta(days=1), previous + timedelta(days=1)),
                                   (end - timedelta(days=1), end)])
        self.assertEqual(len(failures), 2)
        self.assertEqual(completed_years, {2026})
        self.assertEqual(completed_created, [])

    def test_created_name_lane_hydration_failure_keeps_its_checkpoint(self):
        cve = "CVE-2019-13358"
        name = f"researcher/{cve}-PoC"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}"}
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        failures, completed_years, completed_created = [], set(), []
        with patch.object(update_cves, "search_range", side_effect=lambda client, terms, *args:
                          [repo] if terms == "CVE- in:name" else []), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", side_effect=TimeoutError("README unavailable")):
            found = update_cves.discover_github_pocs("token", years=[2026], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=end.date(), include_created=True,
                created_window_end=end, failures=failures, completed_years=completed_years,
                completed_created=completed_created)
        self.assertEqual(found, {})
        self.assertEqual(completed_years, {2026})
        self.assertEqual(completed_created, [])
        self.assertIn("README unavailable", failures[0])

    def test_created_name_lane_deferred_review_keeps_its_checkpoint(self):
        cve = "CVE-2019-13358"
        name = f"DevBlocks42/{cve}"
        repo = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                "description": f"PoC for {cve}"}
        review = next(row for row in update_cves.source_artifacts.load_reviews()
                      if row["cve"] == cve and row["repository"] == name)
        registry = self.root / "reviews.json"
        registry.write_text(json.dumps({"version": 1, "reviews": [review], "exclusions": []}))
        candidates = self.root / "candidates.json"
        end = datetime(2026, 12, 13, 7, tzinfo=timezone.utc)
        completed_created = []
        with patch.object(update_cves.source_artifacts, "REVIEWS", registry), \
                patch.object(update_cves.source_artifacts, "CANDIDATES", candidates), \
                patch.object(update_cves, "search_range", side_effect=lambda client, terms, *args:
                          [repo] if terms == "CVE- in:name" else []), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve}."},
                    {name: [{"name": f"{cve}.py", "type": "blob"}]})):
            update_cves.discover_github_pocs("token", years=[2026], lookback_days=1,
                backfill=False, cve_filter=set(), window_end=end.date(), include_created=True,
                created_window_end=end, completed_created=completed_created)
        self.assertEqual(completed_created, [])

    def test_rest_search_resolves_head_before_scoped_exclusion(self):
        cve = "CVE-2026-31431"
        name = f"AcmeSecurity/{cve}-PoC"
        url = f"https://github.com/{name}"
        old_revision = "a" * 40
        registry = self.root / "reviews.json"
        registry.write_text(json.dumps({"version": 1, "reviews": [], "exclusions": [{
            "cve": cve, "repository": name, "revision": old_revision,
            "revision_scoped": True, "reason": "Pinned source contains no trigger."
        }]}))
        new_revision = "b" * 40
        for revision, expected in ((old_revision, {}),
                                   (new_revision, {cve: [f"{url}/tree/{new_revision}"]})):
            candidate = {"nameWithOwner": name, "url": url, "description": f"{cve} PoC"}
            with self.subTest(revision=revision), \
                    patch.object(update_cves.source_artifacts, "REVIEWS", registry), \
                    patch.object(update_cves, "search_range", return_value=[candidate]), \
                    patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                        {name}, {name: f"Proof of concept for {cve}."},
                        {name: [{"name": "poc.py", "type": "blob"}]})), \
                    patch.object(update_cves, "http_json", return_value={"sha": revision}) as fetch:
                completed = set()
                found = update_cves.discover_github_pocs("token", years=[2026], lookback_days=1,
                    backfill=False, cve_filter=set(), completed_years=completed)
            self.assertEqual(found, expected)
            self.assertEqual(completed, {2026})
            self.assertEqual(candidate["revision"], revision)
            fetch.assert_called_once()
            self.assertEqual(fetch.call_args.args[0],
                             f"https://api.github.com/repos/{name.lower()}/commits/HEAD")

    def test_hydrated_head_replaces_search_revision_before_scoped_publication(self):
        cve = "CVE-2026-31431"
        name = f"AcmeSecurity/{cve}-PoC"
        url = f"https://github.com/{name}"
        searched_revision, hydrated_revision = "a" * 40, "b" * 40
        registry = self.root / "reviews.json"
        registry.write_text(json.dumps({"version": 1, "reviews": [], "exclusions": [{
            "cve": cve, "repository": name, "revision": searched_revision,
            "revision_scoped": True, "reason": "Pinned source contains no trigger."
        }]}))
        candidate = {"nameWithOwner": name, "url": url, "description": f"{cve} PoC",
                     "defaultBranchRef": {"target": {"oid": searched_revision}}}
        with patch.object(update_cves.source_artifacts, "REVIEWS", registry), \
                patch.object(update_cves, "search_range", return_value=[candidate]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=[]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve}."},
                    {name: [{"name": "poc.py", "type": "blob"}]},
                    {name: hydrated_revision})), \
                patch.object(update_cves, "http_json") as fetch:
            found = update_cves.discover_github_pocs(
                "token", years=[2026], lookback_days=1, backfill=False, cve_filter=set())
        self.assertEqual(found, {cve: [f"{url}/tree/{hydrated_revision}"]})
        self.assertEqual(candidate["defaultBranchRef"]["target"]["oid"], hydrated_revision)
        fetch.assert_not_called()

    def test_complete_refresh_requires_contiguous_readme_coverage(self):
        state = {"readme": "2026-12-13T16:46:00+00:00",
                 "readme_current": "2026-12-13T21:00:00+00:00"}
        self.assertFalse(update_cves.readme_coverage_is_contiguous(state))
        cutoff = datetime.fromisoformat(state["readme_current"]) - timedelta(hours=1) - update_cves.README_OVERLAP
        state["readme"] = (cutoff - timedelta(seconds=1)).isoformat()
        self.assertFalse(update_cves.readme_coverage_is_contiguous(state))
        state["readme"] = cutoff.isoformat()
        self.assertTrue(update_cves.readme_coverage_is_contiguous(state))
        from record_full_refresh import record
        with patch.object(update_cves, "load_discovery_state", return_value=state), \
                patch('record_full_refresh.sync_repo_metadata.outstanding_repository_metadata',
                      return_value=set()), \
                patch.object(update_cves, "write_discovery_state") as save:
            self.assertTrue(record(datetime(2026, 12, 13, 21, 0, tzinfo=timezone.utc)))
            save.assert_called_once()

    def test_unavailable_head_for_scoped_exclusion_does_not_complete_year(self):
        cve = "CVE-2026-31431"
        name = f"AcmeSecurity/{cve}-PoC"
        registry = self.root / "reviews.json"
        registry.write_text(json.dumps({"version": 1, "reviews": [], "exclusions": [{
            "cve": cve, "repository": name, "revision": "a" * 40,
            "revision_scoped": True, "reason": "Pinned source contains no trigger."
        }]}))
        candidate = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                     "description": f"{cve} PoC"}
        with patch.object(update_cves.source_artifacts, "REVIEWS", registry), \
                patch.object(update_cves, "search_range", return_value=[candidate]), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"Proof of concept for {cve}."},
                    {name: [{"name": "poc.py", "type": "blob"}]})), \
                patch.object(update_cves, "http_json", side_effect=TimeoutError("HEAD unavailable")):
            failures, completed = [], set()
            found = update_cves.discover_github_pocs("token", years=[2026], lookback_days=1,
                backfill=False, cve_filter=set(), failures=failures, completed_years=completed)
        self.assertEqual(found, {})
        self.assertEqual(completed, set())
        self.assertIn("HEAD unavailable", failures[0])

    def test_failed_reviewed_replay_keeps_successful_search_results(self):
        cve, name = "CVE-2026-109618", "researcher/widget-poc"
        candidate = {"nameWithOwner": name, "url": f"https://github.com/{name}",
                     "description": f"PoC for {cve}"}
        failures, completed = [], set()
        with patch.object(update_cves, "search_range", return_value=[candidate]), \
                patch.object(update_cves.source_artifacts, "load_reviews", return_value=[{"cve": cve}]), \
                patch.object(update_cves.source_artifacts, "pending_reviewed_names", return_value=["other/reviewed"]), \
                patch.object(update_cves.source_artifacts, "reviewed_cves", return_value={cve}), \
                patch.object(update_cves, "http_json", side_effect=TimeoutError("replay unavailable")), \
                patch.object(update_cves, "attach_source_artifacts"), \
                patch.object(update_cves.GitHubClient, "fetch_readmes", return_value=(
                    {name}, {name: f"PoC for {cve}"}, {name: [{"name": "poc.py"}]})):
            found = update_cves.discover_github_pocs("token", years=[2026], lookback_days=1,
                backfill=False, cve_filter=set(), failures=failures, completed_years=completed)
        self.assertEqual(found, {cve: [candidate["url"]]})
        self.assertEqual(completed, set())
        self.assertIn("replay unavailable", failures[0])

    def test_enrichment_preserves_curated_links_and_updates_placeholder(self):
        cve = "CVE-2026-109618"
        path = update_cves.CVES / "2026" / f"{cve}.md"
        path.parent.mkdir(parents=True)
        path.write_text(update_cves.build_markdown(cve, update_cves.pending_details(),
            ["https://github.com/example/php2shell"], []) + "\n#### Nuclei\n- https://example.com/template.yaml\n")
        with patch.object(update_cves, "http_json", return_value=None):
            update_cves.ensure_cve_entries([cve], dry_run=False)
        details = update_cves.CVEDetails("Official description", ["PHP"], [], [], title="PHP vulnerability")
        update_cves.refresh_record_header(path, details, {}, dry_run=False)
        text = path.read_text()
        self.assertIn("Official description", text)
        self.assertIn("https://github.com/example/php2shell", text)
        self.assertIn("#### Nuclei\n- https://example.com/template.yaml", text)
        self.assertNotIn(update_cves.PENDING_DESCRIPTION, text)
        self.assertEqual(update_cves.markdown_record_status(text), "PUBLISHED")

    def test_published_description_corrections_preserve_poc_sections(self):
        cve = "CVE-2026-104286"
        path = update_cves.CVES / "2026" / f"{cve}.md"
        path.parent.mkdir(parents=True)
        old = update_cves.CVEDetails("Affected: FortiMail 8.0 and 7.6.", ["FortiMail"], [], [])
        corrected = update_cves.CVEDetails("Affected: FortiMail 8.0, 7.6 and all 7.0 versions.", ["FortiMail"], [], [])
        for newline in ("\n", "\r\n"):
            text = (update_cves.build_markdown(cve, old, ["https://github.com/example/poc"], [])
                    + "\n#### Nuclei\n- https://example.com/template.yaml\n").replace("\n", newline)
            path.write_bytes(text.encode())
            self.assertTrue(update_cves.refresh_record_header(path, corrected, {}, dry_run=True))
            self.assertEqual(path.read_bytes().decode(), text)
            self.assertTrue(update_cves.refresh_record_header(path, corrected, {}, dry_run=False))
            saved = path.read_bytes().decode()
            self.assertIn(corrected.description, saved)
            self.assertNotIn(old.description, saved)
            self.assertEqual(saved.split("### POC", 1)[1], text.split("### POC", 1)[1])
            self.assertFalse(update_cves.refresh_record_header(path, corrected, {}, dry_run=False))

    def test_description_refresh_preserves_nested_headings_and_exact_line_endings(self):
        cve = "CVE-2026-8723"
        path = update_cves.CVES / "2026" / f"{cve}.md"
        path.parent.mkdir(parents=True)
        details = update_cves.CVEDetails("Summary.\r\n\r\n### Details\n\tCode.  \n\n### Description\nImpact.\n\n### POC\nReproduction notes.", [], [], [])
        for newline in ("\n", "\r\n"):
            expected = update_cves.build_markdown(cve, details, ["https://example.org/poc.py"], []).replace("\n", newline)
            path.write_bytes(expected.encode())
            self.assertFalse(update_cves.refresh_record_header(path, details, {}, dry_run=False))
            self.assertEqual(path.read_bytes(), expected.encode())
            old = expected.replace("Summary.", "Old summary.").replace("Code.", "Old code.")
            path.write_bytes(old.encode())
            self.assertTrue(update_cves.refresh_record_header(path, details, {}, dry_run=False))
            self.assertEqual(path.read_bytes(), expected.encode())
        mixed = expected.replace("\r\n", "\n").replace("Summary.\n", "Summary.\r\n")
        path.write_bytes(mixed.encode())
        self.assertTrue(update_cves.refresh_record_header(path, details, {}, dry_run=False))
        self.assertEqual(path.read_bytes(), expected.replace("\r\n", "\n").encode())

    def test_cached_rejected_identifier_is_not_republished(self):
        cve = "CVE-2026-109618"
        update_cves.RECORD_STATE_FILE.write_text(json.dumps({cve: {"status": "REJECTED", "checked": "2026-10-21"}}))
        with patch.object(update_cves, "discover_github_pocs", return_value={cve: ["https://github.com/example/poc"]}), \
                patch.object(update_cves, "http_json") as fetch:
            self.main()
        fetch.assert_not_called()
        self.assertFalse((update_cves.CVES / "2026" / f"{cve}.md").exists())
        self.assertEqual(json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())["pending"], {})

    def test_filtered_pending_recovery_leaves_other_candidates_queued(self):
        wanted, other = "CVE-2026-109618", "CVE-2026-109619"
        pending = {c: {"github": ["https://github.com/example/poc"], "references": [],
                       "status": "UNAVAILABLE", "checked": "2026-10-21"} for c in [wanted, other]}
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({"years": {}, "pending": pending}))
        with patch.object(update_cves, "http_json", return_value=None):
            self.main(skip_github=True, pending_only=True, cve=[wanted])
        self.assertTrue((update_cves.CVES / "2026" / f"{wanted}.md").exists())
        self.assertFalse((update_cves.CVES / "2026" / f"{other}.md").exists())
        self.assertEqual(json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())["pending"][other], pending[other])

    def test_readme_only_merges_existing_pending_links(self):
        cve = "CVE-2016-109618"
        first = "https://github.com/example/first"
        second = "https://github.com/example/second"
        pending = {cve: {"github": [first], "references": [],
                         "status": "UNAVAILABLE", "checked": "2026-12-12T00:00:00+00:00"}}
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({"years": {}, "pending": pending}))
        with patch.object(update_cves, "discover_github_pocs", return_value={cve: [second]}), \
                patch.object(update_cves, "http_json", return_value=None):
            self.main(readme_only=True)
        saved = json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())["pending"][cve]
        self.assertEqual(saved["github"], [first, second])

    def test_readme_only_keeps_pending_link_when_cve_becomes_published(self):
        cve = "CVE-2016-109618"
        first = "https://github.com/example/first"
        second = "https://github.com/example/second"
        update_cves.DISCOVERY_STATE_FILE.write_text(json.dumps({"years": {}, "pending": {
            cve: {"github": [first], "references": [], "status": "UNAVAILABLE",
                  "checked": "2026-12-12T00:00:00+00:00"}
        }}))
        record = {"cveMetadata": {"cveId": cve, "state": "PUBLISHED"},
                  "containers": {"cna": {"descriptions": [{"lang": "en", "value": "Published"}]}}}
        with patch.object(update_cves, "discover_github_pocs", return_value={cve: [second]}), \
                patch.object(update_cves, "http_json", return_value=record):
            self.main(readme_only=True)
        page = (update_cves.CVES / "2016" / f"{cve}.md").read_text()
        self.assertIn(first, page)
        self.assertIn(second, page)
        self.assertNotIn(cve, json.loads(update_cves.DISCOVERY_STATE_FILE.read_text())["pending"])

    def test_cve_feed_outage_does_not_block_github_publication_or_advance_delta(self):
        cve = "CVE-2026-109618"
        update_cves.STATE_FILE.write_text('{"cvelist_fetch_time":"2026-10-20T00:00:00Z"}')
        with patch.object(update_cves, "load_incremental_records", side_effect=TimeoutError("CVE feed unavailable")), \
                patch.object(update_cves, "discover_github_pocs", return_value={cve: ["https://github.com/example/poc"]}), \
                patch.object(update_cves, "http_json", return_value=None):
            self.assertEqual(self.main(skip_cvelist=False), 1)
        self.assertTrue((update_cves.CVES / "2026" / f"{cve}.md").exists())
        self.assertEqual(json.loads(update_cves.STATE_FILE.read_text())["cvelist_fetch_time"], "2026-10-20T00:00:00Z")


if __name__ == "__main__":
    unittest.main()
