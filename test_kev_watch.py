"""Unit tests for KEV Watch.

In a tests folder run  python -m unittest discover tests
Next to kev_watch.py run  python -m unittest test_kev_watch
"""

import csv
import json
import sys
import tempfile
import io
import unittest
from unittest import mock
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
# works whether the tests are in a tests folder or next to kev_watch.py
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import kev_watch  # noqa: E402

SAMPLE_CATALOG = next(
    path for path in (HERE.parent / "sample_data" / "sample_kev.json",
                      HERE / "sample_data" / "sample_kev.json",
                      HERE / "sample_kev.json")
    if path.exists())


class NameMatchingTests(unittest.TestCase):
    def test_normalize_removes_punctuation_and_company_words(self):
        self.assertEqual(kev_watch.normalize("Microsoft Corp."), "microsoft")

    def test_exact_and_whole_word_matches(self):
        self.assertTrue(kev_watch.names_match("Windows", "Windows SMB"))
        self.assertTrue(kev_watch.names_match("Log4j2", "log4j2"))

    def test_partial_word_does_not_match(self):
        self.assertFalse(kev_watch.names_match("Win", "Windows"))
        self.assertFalse(kev_watch.names_match("Office", "Officer"))

    def test_empty_names_do_not_match(self):
        self.assertFalse(kev_watch.names_match("", "Windows"))

    def test_alias_lets_chrome_match_chromium(self):
        self.assertTrue(kev_watch.names_match("Chrome", "Chromium WebP"))


class StatusTests(unittest.TestCase):
    today = date(2026, 12, 2)

    def test_overdue(self):
        self.assertEqual(
            kev_watch.status_for(
                "2026-11-30",
                self.today),
            "OVERDUE by 2 days")

    def test_due_today(self):
        self.assertEqual(
            kev_watch.status_for(
                "2026-12-02",
                self.today),
            "Due today")

    def test_future(self):
        self.assertEqual(
            kev_watch.status_for(
                "2026-12-09",
                self.today),
            "Due in 7 days")

    def test_bad_date(self):
        self.assertEqual(
            kev_watch.status_for(
                "not a date",
                self.today),
            "Unknown")


class FileLoadingTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name)

    def tearDown(self):
        self.folder.cleanup()

    def test_inventory_missing_column(self):
        bad = self.path / "bad.csv"
        bad.write_text("hostname,vendor,product\nPC1,Microsoft,Windows\n")
        with self.assertRaises(ValueError):
            kev_watch.load_inventory(bad)

    def test_inventory_skips_blank_vendor(self):
        good = self.path / "inv.csv"
        good.write_text(
            "hostname,vendor,product,version\n"
            "PC1,,Windows,10\n"
            "PC2,Apache,Log4j2,2.14\n")
        items = kev_watch.load_inventory(good)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["hostname"], "PC2")

    def test_missing_inventory_file(self):
        with self.assertRaises(ValueError):
            kev_watch.load_inventory(self.path / "nope.csv")

    def test_catalog_invalid_json(self):
        bad = self.path / "bad.json"
        bad.write_text("this is not json")
        with self.assertRaises(ValueError):
            kev_watch.load_catalog(bad)

    def test_catalog_without_vulnerability_list(self):
        bad = self.path / "bad.json"
        bad.write_text(json.dumps({"title": "oops"}))
        with self.assertRaises(ValueError):
            kev_watch.load_catalog(bad)

    def test_download_refuses_http(self):
        url = "http://example.com/x.json"
        self.assertFalse(kev_watch.download_catalog(url, self.path / "c.json"))


class FakeResponse(io.BytesIO):
    """Stands in for the object urlopen returns, so tests need no internet."""
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.dest = Path(self.folder.name) / "catalog.json"

    def tearDown(self):
        self.folder.cleanup()

    def test_good_download_is_saved(self):
        body = SAMPLE_CATALOG.read_bytes()
        fake = FakeResponse(body)
        with mock.patch.object(kev_watch, "urlopen", return_value=fake):
            self.assertTrue(
                kev_watch.download_catalog(
                    dest=self.dest, retries=1))
        self.assertEqual(len(kev_watch.load_catalog(self.dest)), 6)

    def test_invalid_json_is_not_saved(self):
        fake = FakeResponse(b"<html>blocked</html>")
        with mock.patch.object(kev_watch, "urlopen", return_value=fake):
            self.assertFalse(
                kev_watch.download_catalog(
                    dest=self.dest, retries=1))
        self.assertFalse(self.dest.exists())

    def test_network_error_returns_false(self):
        error = OSError("no network")
        with mock.patch.object(kev_watch, "urlopen", side_effect=error):
            self.assertFalse(
                kev_watch.download_catalog(
                    dest=self.dest, retries=1))


class MatchingAndReportTests(unittest.TestCase):
    def setUp(self):
        self.catalog = kev_watch.load_catalog(SAMPLE_CATALOG)
        self.inventory = [
            {"hostname": "SRV1", "vendor": "Apache",
                "product": "Log4j2", "version": "2.14.1"},
            {"hostname": "PC1",
             "vendor": "Zoom",
             "product": "Zoom Client",
             "version": "5.15"},
        ]

    def test_known_product_matches_and_unknown_does_not(self):
        matches = kev_watch.match_inventory(
            self.inventory, self.catalog, date(2026, 12, 2))
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["cve_id"], "CVE-2021-44228")
        self.assertTrue(matches[0]["status"].startswith("OVERDUE"))

    def test_same_vendor_different_product_does_not_match(self):
        inventory = [{"hostname": "PC1", "vendor": "Microsoft",
                      "product": "Paint", "version": "1"}]
        self.assertEqual(
            kev_watch.match_inventory(
                inventory, self.catalog), [])

    def test_safe_cell_blocks_formulas(self):
        self.assertEqual(kev_watch.safe_cell("=1+1"), "'=1+1")
        self.assertEqual(kev_watch.safe_cell("Windows"), "Windows")

    def test_full_run_creates_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            inventory = Path(folder) / "inventory.csv"
            inventory.write_text(
                "hostname,vendor,product,version\nSRV1,Apache,Log4j2,2.14.1\n")
            out = Path(folder) / "reports"
            code = kev_watch.main(["--inventory", str(inventory),
                                   "--catalog-file", str(SAMPLE_CATALOG),
                                   "--output-dir", str(out)])
            self.assertEqual(code, 0)
            csv_files = list(out.glob("kev_report_*.csv"))
            html_files = list(out.glob("kev_report_*.html"))
            self.assertEqual(len(csv_files), 1)
            self.assertEqual(len(html_files), 1)
            with open(csv_files[0], newline="", encoding="utf-8") as file:
                rows = list(csv.DictReader(file))
            self.assertEqual(rows[0]["cve_id"], "CVE-2021-44228")

    def test_html_report_escapes_values(self):
        with tempfile.TemporaryDirectory() as folder:
            match = {key: "x" for key in kev_watch.REPORT_COLUMNS}
            match["hostname"] = "<script>alert(1)</script>"
            match["status"] = "Due in 3 days"
            match["ransomware_use"] = "Unknown"
            target = Path(folder) / "r.html"
            kev_watch.write_html_report([match], target, 1)
            text = target.read_text(encoding="utf-8")
            self.assertNotIn("<script>alert(1)</script>", text)
            self.assertIn("&lt;script&gt;", text)

    def test_bad_inventory_path_returns_error_code(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = str(Path(folder) / "missing.csv")
            code = kev_watch.main(["--inventory", missing,
                                   "--catalog-file", str(SAMPLE_CATALOG),
                                   "--output-dir", folder])
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
