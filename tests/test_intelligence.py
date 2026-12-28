"""Offline tests of the two opt-in public intelligence signals."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from supplier_triage.breaches import BreachCatalogue, CATALOGUE, MAX_BYTES
from supplier_triage.cli import main
from supplier_triage.engine import run_triage
from supplier_triage.monitoring import compare_snapshot
from supplier_triage.renderer import render_markdown


def _record(**changes):
    return {
        "Domain": "example.org", "Name": "Example", "BreachDate": "2022-10-14",
        "IsVerified": True, "IsRetired": False, "IsFabricated": False, "IsSpamList": False,
        "IsMalware": False, "IsStealerLog": False, "IsSensitive": False,
        "Description": "Untrusted HTML", **changes,
    }


def _feed(*records):
    return 200, json.dumps(records).encode(), CATALOGUE


@patch("supplier_triage.breaches._http_get_bytes")
class TestBreachCatalogue(unittest.TestCase):
    def test_exact_match_and_no_domain_leak(self, fetch):
        fetch.return_value = _feed(_record(), _record(Domain="other.example.org"))
        catalogue = BreachCatalogue()
        result = catalogue.lookup("https://WWW.Example.org./help", 2)
        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(result["catalogue_size"], 2)
        self.assertEqual(result["matches"], [
            {"name": "Example", "breach_date": "2022-10-14", "source_url": CATALOGUE}
        ])
        self.assertNotIn("Untrusted HTML", json.dumps(result))
        for host in ("tenant.example.org", "example.org.test", "notexample.org"):
            miss = catalogue.lookup("https://" + host, 2)
            self.assertEqual(miss["status"], "ASK_VENDOR")
            self.assertEqual(miss["reason"], "no_verified_match")
        fetch.assert_called_once_with(CATALOGUE, headers={"Accept": "application/json"},
                                      timeout=2, max_bytes=MAX_BYTES + 1)

    def test_excludes_unreliable_records(self, fetch):
        records = [_record(**{flag: True}) for flag in (
            "IsRetired", "IsSpamList", "IsFabricated", "IsMalware", "IsStealerLog", "IsSensitive"
        )]
        records.extend([_record(IsVerified=False), _record(IsVerified="true"), _record(Domain=""),
                        _record(BreachDate="invalid"), _record(IsMalware=None)])
        fetch.return_value = _feed(*records)
        report = BreachCatalogue().lookup("https://example.org", 2)
        self.assertEqual(report["status"], "ASK_VENDOR")
        self.assertFalse(report["matches"])

    def test_errors_are_distinct_from_a_valid_miss_and_never_retried(self, fetch):
        for response in ((429, b"", CATALOGUE), (None, b"", CATALOGUE),
                         (200, b"{", CATALOGUE), (200, b"[]", CATALOGUE),
                         (200, b"[null]", CATALOGUE), (200, b"x" * (MAX_BYTES + 1), CATALOGUE),
                         (200, _feed(_record())[1], "https://example.org/redirect")):
            with self.subTest(code=response[0], size=len(response[1])):
                fetch.reset_mock()
                fetch.return_value = response
                catalogue = BreachCatalogue()
                for domain in ("example.org", "example.net"):
                    report = catalogue.lookup("https://" + domain, 2)
                    self.assertEqual(report["status"], "ASK_VENDOR")
                    self.assertEqual(report["reason"], "unavailable")
                    self.assertIsNone(report["catalogue_size"])
                fetch.assert_called_once()

    def test_invalid_domains_do_not_trigger_downloads(self, fetch):
        catalogue = BreachCatalogue()
        for vendor in ("https://user@example.org", "127.0.0.1", "https://[", "ftp://example.org"):
            self.assertEqual(catalogue.lookup(vendor, 2)["reason"], "invalid_domain")
        fetch.assert_not_called()

    def test_older_cached_reports_still_render(self, fetch):
        report = run_triage("example.org", prefetched_documents=[])
        del report.breach_history, report.snapshot_diff
        self.assertNotIn("Public intelligence", render_markdown(report))
        self.assertNotIn("snapshot_diff", report.to_dict())

    @patch("supplier_triage.engine.collect_vendor_evidence", return_value=([], {}))
    def test_no_matching_on_a_guessed_domain(self, collect, fetch):
        report = run_triage("Example", breach_catalogue=BreachCatalogue())
        self.assertEqual(report.breach_history["reason"], "invalid_domain")
        self.assertEqual(report.breach_history["status"], "ASK_VENDOR")
        fetch.assert_not_called()

    def test_no_implicit_requests(self, fetch):
        result = run_triage("example.org", prefetched_documents=[], breach_catalogue=BreachCatalogue())
        self.assertNotIn("breach_history", result.to_dict())
        self.assertNotIn("snapshot_diff", result.to_dict())
        self.assertNotIn("Public intelligence", render_markdown(result))
        fetch.assert_not_called()

    @patch("supplier_triage.engine.collect_vendor_evidence", return_value=([], {}))
    def test_benchmark_shares_request_and_leaves_rubric_alone(self, collect, fetch):
        fetch.return_value = _feed(_record())
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            root = Path(tmp)
            config = root / "vendors.json"
            config.write_text(json.dumps([{"name": "One", "url": "https://example.org"},
                                          {"name": "Two", "url": "https://example.net"}]))
            rc = main(["benchmark", "--config", str(config), "--output-dir", tmp,
                       "--format", "md", "--hibp", "--previous-dir", str(root / "missing")])
            self.assertEqual(rc, 0)
            one, two = (json.loads((root / f"{slug}.json").read_text()) for slug in ("one", "two"))
            self.assertEqual(one["breach_history"]["status"], "REVIEW")
            self.assertEqual(two["breach_history"]["status"], "ASK_VENDOR")
            self.assertEqual(one["snapshot_diff"]["status"], "ASK_VENDOR")
            self.assertEqual(one["findings"], two["findings"])
            self.assertEqual(len(one["findings"]), 18)
            self.assertEqual(one["tier"], two["tier"])
            md = (root / "one.md").read_text()
            self.assertIn(CATALOGUE, md)
            self.assertIn("[Have I Been Pwned](https://haveibeenpwned.com/)", md)
            self.assertIn("2022-10-14", md)
            self.assertIn("No eligible exact domain match", (root / "two.md").read_text())
            fetch.assert_called_once()


class TestSnapshot(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "example.json"
        self.current = run_triage("example.org", prefetched_documents=[])
        self.current.dns_posture = {
            "dmarc_policy": "reject", "dmarc_source_url": "https://example.org/dmarc",
            "spf_policy": "hardfail (-all)", "source_url": "https://example.org/txt",
        }
        self.current.statuspage_info = {"indicator": "none", "api_url": "https://example.org/status"}
        self.current.policy_freshness = [{"date_iso": "2025-04-01", "url": "https://example.org/policy"}]
        self.previous = self.current.to_dict()
        self.previous["generated_at_london"] = "2025-04-02 10:00 BST"
        self.path.write_text(json.dumps(self.previous))

    def test_unchanged_and_changed_values_have_exact_sources(self):
        same = compare_snapshot(self.current, self.root)
        self.assertEqual(same["change_count"], 0)
        self.assertEqual(len(same["comparisons"]), 4)
        self.current.dns_posture["dmarc_policy"] = "none"
        self.current.statuspage_info["indicator"] = "major"
        self.current.policy_freshness[0]["date_iso"] = "2025-04-03"
        diff = compare_snapshot(self.current, self.root)
        self.assertEqual(diff["change_count"], 3)
        self.assertEqual(diff["status"], "REVIEW")
        self.assertEqual(diff["ask_vendor"], [])
        self.current.snapshot_diff = diff
        md = render_markdown(self.current)
        self.assertIn("https://example.org/policy", md)
        self.assertIn("https://example.org/status", md)
        self.assertIn("https://example.org/dmarc", md)
        self.assertIn("from `reject` to `none`", md)

    def test_gaps_and_changed_urls_are_not_regressions(self):
        self.current.statuspage_info = {}
        self.current.policy_freshness[0]["url"] = "https://example.org/new"
        self.current.dns_posture["spf_policy"] = "missing"
        diff = compare_snapshot(self.current, self.root)
        self.assertEqual(diff["change_count"], 0)
        self.assertEqual(len(diff["comparisons"]), 1)
        self.assertEqual(diff["ask_vendor"], ["Document date", "SPF", "Service status"])
        self.current.dns_posture.clear()
        diff = compare_snapshot(self.current, self.root)
        self.assertEqual(diff["status"], "ASK_VENDOR")
        self.assertIsNone(diff["change_count"])

    def test_stale_or_untrusted_input(self):
        for previous in (None, [], {**self.previous, "vendor_url": "https://other.example.org"},
                         {**self.previous, "dns_posture": []},
                         {**self.previous, "generated_at_london": "[click](file:///bad)"}):
            self.path.write_text(json.dumps(previous))
            self.assertEqual(compare_snapshot(self.current, self.root)["status"], "ASK_VENDOR")
        self.path.write_text("{")
        self.assertEqual(compare_snapshot(self.current, self.root)["reason"], "snapshot_unavailable")

    def test_month_only_dates_have_no_invented_day(self):
        policy = self.current.policy_freshness[0]
        policy["matched_text"] = "Last updated April 2025"
        self.path.write_text(json.dumps(self.current.to_dict()))
        policy.update(date_iso="2025-05-01", matched_text="Last updated May 2025")
        diff = compare_snapshot(self.current, self.root)
        change, = [row for row in diff["comparisons"] if row["changed"]]
        self.assertEqual((change["before"], change["after"]), ("2025-04", "2025-05"))
        policy["matched_text"] = "Last updated May 1, 2025"
        diff = compare_snapshot(self.current, self.root)
        self.assertEqual(diff["ask_vendor"], ["Document date"])
        self.assertEqual(diff["change_count"], 0)

    def test_future_timestamp_rejected(self):
        self.previous["generated_at_london"] = "9999-01-01 00:00 GMT"
        self.path.write_text(json.dumps(self.previous))
        self.assertEqual(compare_snapshot(self.current, self.root)["reason"], "future_snapshot")

    @patch("socket.getaddrinfo", side_effect=AssertionError("No DNS during local comparison"))
    def test_comparison_never_resolves_saved_urls(self, lookup):
        self.current.policy_freshness[0]["url"] = "http://127.0.0.1/"
        self.path.write_text(json.dumps(self.current.to_dict()))
        self.current.snapshot_diff = compare_snapshot(self.current, self.root)
        self.assertNotIn("127.0.0.1", json.dumps(self.current.snapshot_diff))
        self.assertIn("https://example.org/dmarc", render_markdown(self.current))
        lookup.assert_not_called()

    def test_cli_preserves_baseline(self):
        with self.assertRaises(SystemExit), redirect_stderr(StringIO()):
            main(["triage", "example.org", "--previous-dir", str(self.root), "--output-dir", str(self.root)])
        self.assertEqual(json.loads(self.path.read_text()), self.previous)
