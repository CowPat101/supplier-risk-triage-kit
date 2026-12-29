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
            self.assertEqual(len(one["findings"]), 22)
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


# ---------------------------------------------------------------------------
# V3 Threat-Intelligence Signals (offline fixture tests)
# ---------------------------------------------------------------------------

from datetime import datetime, timezone
import urllib.request

from supplier_triage.collector import _PublicOnlyRedirectHandler
from supplier_triage.intelligence import (
    CISA_ICS_FEED_URL,
    CISA_KEV_URL,
    EDPB_RSS_URL,
    HIBP_CATALOGUE_URL,
    HIBP_LICENCE_URL,
    HIBP_PROVIDER_URL,
    MAX_LOOKALIKE_CANDIDATES,
    OSV_QUERYBATCH_URL,
    SIGNAL_IDS,
    UK_ICO_ENFORCEMENT_URL,
    VALID_CONFIDENCES,
    VALID_SIGNAL_STATUSES,
    _discover_status_origins,
    _http_request,
    analyse_statuspage_incidents,
    clear_feed_caches,
    collect_intelligence,
    extract_package_and_repo_targets,
    generate_lookalike_candidates,
    match_ics_advisories,
    match_kev_catalogue,
    match_regulatory_items,
    parse_edpb_rss_xml,
    parse_email_security_records,
    parse_ics_advisories_xml,
    parse_mta_sts_policy,
    parse_security_txt,
    summarise_tls_hygiene,
    wrap_hibp_breach_history,
)
from supplier_triage.models import FetchedDocument


_FIXTURE_KEV = {
    "catalogVersion": "2026.12.28",
    "dateReleased": "2026-12-28T18:00:00Z",
    "count": 3,
    "vulnerabilities": [
        {
            "cveID": "CVE-2026-11111",
            "vendorProject": "AcmeCorp",
            "product": "Acme Gateway",
            "vulnerabilityName": "AcmeCorp Gateway Auth Bypass",
            "dateAdded": "2026-11-15",
            "dueDate": "2026-12-06",
            "knownRansomwareCampaignUse": "Known",
            "notes": "https://acmecorp.example/advisories/2026-01",
        },
        {
            "cveID": "CVE-2024-22222",
            "vendorProject": "Linear Systems Corp",
            "product": "Legacy Controller",
            "vulnerabilityName": "Legacy Buffer Overflow",
            "dateAdded": "2024-03-10",
            "dueDate": "2024-03-31",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "https://linearsystems-old.example/cve",
        },
        {
            "cveID": "CVE-2025-33333",
            "vendorProject": "WidgetCo",
            "product": "Widget Engine",
            "vulnerabilityName": "Widget RCE",
            "dateAdded": "2025-05-01",
            "dueDate": "2025-05-22",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "https://widgetco.example/sec",
        },
    ],
}

_FIXTURE_ICS_XML = b"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0">
  <channel>
    <title>ICS Advisories</title>
    <item>
      <title>AcmeCorp PLC Controller Series 9</title>
      <link>https://www.cisa.gov/news-events/ics-advisories/icsa-26-300-01</link>
      <pubDate>Thu, 17 Dec 2026 12:00:00 +0000</pubDate>
      <description>&lt;p&gt;A CVSS v3.1 base score of 9.8 has been calculated for CVE-2026-44444 affecting acmecorp.example.&lt;/p&gt;</description>
    </item>
    <item>
      <title>TurbineTech RTU-500</title>
      <link>https://www.cisa.gov/news-events/ics-advisories/icsa-26-300-02</link>
      <pubDate>Wed, 16 Dec 2026 12:00:00 +0000</pubDate>
      <description>&lt;p&gt;Improper authentication in RTU firmware (CVE-2026-44445).&lt;/p&gt;</description>
    </item>
  </channel>
</rss>
"""

_FIXTURE_EDPB_XML = b"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0">
  <channel>
    <title>EDPB News</title>
    <item>
      <title>Supervisory authority imposes administrative fine on AcmeCorp over GDPR transfer breach</title>
      <link>https://www.edpb.europa.eu/news/news/2026/acmecorp-fine_en</link>
      <pubDate>Mon, 14 Dec 2026 10:00:00 +0000</pubDate>
      <description>&lt;p&gt;An administrative fine was issued following an investigation into acmecorp.example.&lt;/p&gt;</description>
    </item>
    <item>
      <title>EDPB publishes annual guidelines on linear data minimisation</title>
      <link>https://www.edpb.europa.eu/news/news/2026/guidelines_en</link>
      <pubDate>Fri, 11 Dec 2026 10:00:00 +0000</pubDate>
      <description>&lt;p&gt;General guidance document for controllers.&lt;/p&gt;</description>
    </item>
  </channel>
</rss>
"""


class _FakeSsrfRedirectOpener:
    def __init__(self, handlers: tuple[object, ...], target: str, followed: list[str]) -> None:
        self.handlers = handlers
        self.target = target
        self.followed = followed

    def open(self, req: urllib.request.Request, timeout: float | None = None):
        guard = next((h for h in self.handlers if isinstance(h, _PublicOnlyRedirectHandler)), None)
        if guard is not None:
            guard.redirect_request(req, None, 302, "Found", {}, self.target)
        self.followed.append(self.target)
        raise AssertionError("Should have blocked SSRF redirect before following")


class TestIntelligenceContractAndSsrf(unittest.TestCase):
    def setUp(self) -> None:
        clear_feed_caches(clear_disk=False)

    def test_blocked_and_private_targets_never_make_outbound_requests(self) -> None:
        with patch("urllib.request.urlopen", side_effect=AssertionError("no network allowed")), patch(
            "urllib.request.build_opener", side_effect=AssertionError("no network allowed")
        ), patch("supplier_triage.intelligence.inspect_tls_posture", side_effect=AssertionError("no TLS allowed")):
            for bad_url in (
                "http://127.0.0.1/",
                "http://169.254.169.254/latest/meta-data/",
                "http://localhost:8000",
                "https://intranet.local",
                "ftp://example.com",
            ):
                with self.subTest(url=bad_url):
                    res = collect_intelligence("TestVendor", bad_url)
                    self.assertEqual(res["score_mode"], "unscored_by_default")
                    self.assertIn("checked_at", res)
                    self.assertEqual([s["id"] for s in res["signals"]], list(SIGNAL_IDS))
                    for sig in res["signals"]:
                        self.assertEqual(sig["status"], "ask_vendor")
                        self.assertIn(sig["confidence"], VALID_CONFIDENCES)

    def test_http_request_blocks_private_post_and_ssrf_redirects(self) -> None:
        with patch("urllib.request.build_opener", side_effect=AssertionError("must block before open")):
            st, body, _, _ = _http_request("http://127.0.0.1/api", method="POST", data=b"{}")
            self.assertIsNone(st)
            self.assertEqual(body, b"")

        for target in ("http://169.254.169.254/latest/meta-data/", "http://127.0.0.1/"):
            followed: list[str] = []

            def fake_opener(*handlers: object, _t: str = target, _f: list[str] = followed):
                return _FakeSsrfRedirectOpener(handlers, _t, _f)

            with patch("urllib.request.build_opener", side_effect=fake_opener):
                st, body, _, _ = _http_request("https://example.com/start", timeout=2.0)
            self.assertIsNone(st)
            self.assertEqual(body, b"")
            self.assertEqual(followed, [])


class TestKevExposure(unittest.TestCase):
    def test_kev_matches_exact_vendor_documented_cve_and_suppresses_ambiguous(self) -> None:
        matches = match_kev_catalogue(_FIXTURE_KEV, "AcmeCorp", "acmecorp.example")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["cve_id"], "CVE-2026-11111")
        self.assertEqual(matches[0]["match_reason"], "advisory_domain_match")

        cve_matches = match_kev_catalogue(_FIXTURE_KEV, "Unrelated", "other.example", cve_ids={"CVE-2025-33333"})
        self.assertEqual(len(cve_matches), 1)
        self.assertEqual(cve_matches[0]["match_reason"], "documented_cve_match")

        # A match that needed a descriptive word removed is only ever a loose one, for every name
        loose = match_kev_catalogue(_FIXTURE_KEV, "Linear", "linear.app")
        self.assertEqual([m["match_reason"] for m in loose], ["vendor_project_token"])
        other = {"vulnerabilities": [{"cveID": "CVE-2026-55555", "vendorProject": "Northwind Holdings Group", "product": "Box"}]}
        self.assertEqual(match_kev_catalogue(other, "Northwind", "northwind.example")[0]["match_reason"], "vendor_project_token")


class TestOsvAndGithubAdvisories(unittest.TestCase):
    def test_extracts_only_vendor_owned_repos_and_explicit_packages(self) -> None:
        html = (
            '<a href="https://github.com/acmecorp/acme-sdk">SDK</a>'
            '<a href="https://github.com/facebook/react">React</a>'
            '<a href="https://www.npmjs.com/package/@acmecorp/client">npm</a>'
            '<a href="https://pypi.org/project/acmecorp-py/">pypi</a>'
        )
        repos, pkgs = extract_package_and_repo_targets("AcmeCorp", "acmecorp.example", homepage_html=html)
        self.assertEqual(repos, [("acmecorp", "acme-sdk")])
        self.assertEqual(pkgs, [("npm", "@acmecorp/client"), ("PyPI", "acmecorp-py")])

    def test_bare_org_only_returns_ask_vendor_not_clear(self) -> None:
        from supplier_triage.intelligence import _check_osv_advisories

        html = '<a href="https://github.com/lmn">GitHub</a>'
        with patch("supplier_triage.intelligence._http_request", side_effect=AssertionError("should not query")):
            sig = _check_osv_advisories("Lmn", "lmn.app", None, html, timeout=2.0)
        self.assertEqual(sig["status"], "ask_vendor")
        self.assertEqual(sig["details"]["reason"], "no_unambiguous_repos_or_packages_to_query")
        self.assertEqual(sig["url"], "https://github.com/lmn")

    def test_combines_github_and_osv_advisories_offline(self) -> None:
        from supplier_triage.intelligence import _check_osv_advisories

        gh_resp = json.dumps(
            [
                {
                    "ghsa_id": "GHSA-1111-2222-3333",
                    "cve_id": "CVE-2026-99999",
                    "severity": "high",
                    "summary": "Auth bypass in SDK",
                    "published_at": "2026-10-01T00:00:00Z",
                    "html_url": "https://github.com/acmecorp/acme-sdk/security/advisories/GHSA-1111-2222-3333",
                }
            ]
        ).encode()
        osv_resp = json.dumps(
            {
                "results": [
                    {"vulns": [{"id": "GHSA-1111-2222-3333", "modified": "2026-10-01T00:00:00Z"}]},
                    {"vulns": [{"id": "PYSEC-2026-42", "modified": "2026-11-02T00:00:00Z"}]},
                ]
            }
        ).encode()

        def fake_http(url, **kwargs):
            if "api.github.com" in url:
                return 200, gh_resp, url, {}
            if url == OSV_QUERYBATCH_URL:
                return 200, osv_resp, url, {}
            return 404, b"", url, {}

        html = (
            '<a href="https://github.com/acmecorp/acme-sdk">SDK</a>'
            '<a href="https://www.npmjs.com/package/acmecorp">npm</a>'
        )
        with patch("supplier_triage.intelligence._http_request", side_effect=fake_http):
            sig = _check_osv_advisories("AcmeCorp", "acmecorp.example", None, html, timeout=2.0)

        self.assertEqual(sig["status"], "watch")
        self.assertEqual(sig["confidence"], "high")
        self.assertEqual(sig["details"]["advisory_count"], 2)  # deduplicated GHSA + PYSEC
        self.assertEqual(sig["details"]["high_or_critical_count"], 1)


class TestSecurityTxt(unittest.TestCase):
    def test_parse_valid_pgp_signed_expiring_expired_and_invalid(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
        valid_txt = (
            "-----BEGIN PGP SIGNED MESSAGE-----\n"
            "Hash: SHA256\n\n"
            "Contact: mailto:security@acmecorp.example\n"
            "Expires: 2027-06-30T00:00:00Z\n"
            "Policy: https://acmecorp.example/security\n"
            "-----BEGIN PGP SIGNATURE-----\n"
            "iQIzBAEBCAAdFiEE...\n"
            "-----END PGP SIGNATURE-----\n"
        )
        p = parse_security_txt(valid_txt, "https://acmecorp.example/.well-known/security.txt", now=now)
        self.assertTrue(p["valid"])
        self.assertTrue(p["pgp_signed"])
        self.assertEqual(p["expires_status"], "valid")
        self.assertFalse(p["expired"])
        self.assertGreater(p["days_until_expiry"], 150)

        expiring = parse_security_txt(
            "Contact: security@acmecorp.example\nExpires: 2027-01-10T00:00:00Z\n",
            "https://acmecorp.example/.well-known/security.txt",
            now=now,
        )
        self.assertEqual(expiring["expires_status"], "expiring_soon")

        expired = parse_security_txt(
            "Contact: security@acmecorp.example\nExpires: 2026-01-01T00:00:00Z\n",
            "https://acmecorp.example/.well-known/security.txt",
            now=now,
        )
        self.assertTrue(expired["expired"])
        self.assertEqual(expired["expires_status"], "expired")

        no_exp = parse_security_txt(
            "Contact: security@acmecorp.example\n",
            "https://acmecorp.example/security.txt",
            now=now,
        )
        self.assertEqual(no_exp["expires_status"], "missing_expires")

        self.assertFalse(parse_security_txt("<!DOCTYPE html><html>404</html>", "https://x.example/.well-known/security.txt")["valid"])
        self.assertFalse(parse_security_txt("Expires: 2027-01-01T00:00:00Z\n", "https://x.example/.well-known/security.txt")["valid"])

    def test_reuses_prefetched_security_txt_without_http(self) -> None:
        from supplier_triage.intelligence import _check_security_txt

        doc = FetchedDocument(
            requested_url="https://acmecorp.example/.well-known/security.txt",
            final_url="https://acmecorp.example/.well-known/security.txt",
            http_status=200,
            outcome="ok",
            category="Vulnerability & Advisories",
            extracted_text="Contact: mailto:sec@acmecorp.example\nExpires: 2027-10-01T00:00:00Z\n",
        )
        now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
        with patch("supplier_triage.intelligence._http_request", side_effect=AssertionError("must reuse doc")):
            sig = _check_security_txt("acmecorp.example", [doc], timeout=2.0, now=now)
        self.assertEqual(sig["status"], "clear")
        self.assertEqual(sig["url"], "https://acmecorp.example/.well-known/security.txt")


class TestLookalikeDomains(unittest.TestCase):
    def test_candidates_strictly_capped_and_deterministic(self) -> None:
        cands = generate_lookalike_candidates("acmecorp.io", max_candidates=25)
        self.assertLessEqual(len(cands), MAX_LOOKALIKE_CANDIDATES)
        domains = [d for d, _ in cands]
        self.assertNotIn("acmecorp.io", domains)
        self.assertEqual(len(domains), len(set(domains)))
        self.assertIn("acmecorp-login.io", domains)
        self.assertEqual(generate_lookalike_candidates("127.0.0.1"), [])
        self.assertEqual(generate_lookalike_candidates("ab.io"), [])

    def test_lookalike_distinguishes_defensive_vs_external_phishing(self) -> None:
        from supplier_triage.intelligence import _check_lookalike_domains

        def fake_doh(name, rrtype, timeout, **kwargs):
            url = f"https://cloudflare-dns.com/dns-query?name={name}&type={rrtype}"
            if name == "acmecorp.io":
                return {"Status": 0, "Answer": [{"type": 1, "data": "203.0.113.10"}]}, url
            if name == "acmecorp-login.io":
                return {"Status": 0, "Answer": [{"type": 1, "data": "198.51.100.99"}]}, url
            if name == "acmecorp.com":
                return {"Status": 0, "Answer": [{"type": 1, "data": "203.0.113.10"}]}, url
            return {"Status": 3}, url

        with patch("supplier_triage.intelligence._doh_query_json", side_effect=fake_doh):
            sig = _check_lookalike_domains("acmecorp.io", timeout=2.0, budget=2.5)
        self.assertEqual(sig["status"], "watch")
        self.assertEqual(sig["details"]["resolved_count"], 2)
        self.assertEqual(sig["details"]["external_ip_count"], 1)
        self.assertEqual(sig["details"]["phishing_keyword_external_count"], 1)


class TestEmailSecurity(unittest.TestCase):
    def test_mta_sts_and_full_email_security_parsing(self) -> None:
        policy = parse_mta_sts_policy("version: STSv1\nmode: enforce\nmx: mail.acmecorp.example\nmax_age: 604800\n")
        self.assertTrue(policy["valid"])
        self.assertEqual(policy["mode"], "enforce")
        self.assertEqual(policy["max_age"], 604800)

        details = parse_email_security_records(
            "acmecorp.example",
            txt_records=["v=spf1 include:_spf.google.com -all"],
            dmarc_records=["v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@acmecorp.example"],
            mta_sts_txt=["v=STSv1; id=20261201"],
            mta_sts_policy=policy,
            tls_rpt_txt=["v=TLSRPTv1; rua=mailto:tlsrpt@acmecorp.example"],
            bimi_txt=["v=BIMI1; l=https://acmecorp.example/logo.svg; a=https://acmecorp.example/vmc.pem"],
            dnssec_ad=True,
            mx_records=["10 mail.acmecorp.example."],
        )
        self.assertEqual(details["dmarc_policy"], "reject")
        self.assertEqual(details["dmarc_subdomain_policy"], "reject")
        self.assertTrue(details["dmarc_rua_present"])
        self.assertEqual(details["mta_sts"]["mode"], "enforce")
        self.assertTrue(details["tls_rpt"]["present"])
        self.assertTrue(details["bimi"]["present"])
        self.assertTrue(details["dnssec_validated"])

    def test_email_security_status_for_missing_dmarc_and_spf_with_mx(self) -> None:
        from supplier_triage.intelligence import _check_email_security

        def fake_doh(name, rrtype, timeout, **kwargs):
            url = f"https://cloudflare-dns.com/dns-query?name={name}&type={rrtype}"
            if rrtype == "MX":
                return {"Status": 0, "Answer": [{"data": "10 mail.acmecorp.example."}]}, url
            if kwargs.get("dnssec_ok"):
                return {"Status": 0, "AD": False, "Answer": [{"data": "203.0.113.5"}]}, url
            return {"Status": 3}, url

        with patch("supplier_triage.intelligence._doh_query_json", side_effect=fake_doh):
            sig = _check_email_security("acmecorp.example", None, timeout=2.0)
        self.assertEqual(sig["status"], "alert")
        self.assertFalse(sig["details"]["dnssec_validated"])


class TestTlsHygiene(unittest.TestCase):
    def test_tls_hygiene_clear_watch_alert_and_missing(self) -> None:
        base = {
            "host": "acmecorp.example",
            "url": "https://acmecorp.example",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "cert_issuer": "Let's Encrypt",
            "cert_not_after": "Mar 30 00:00:00 2027 GMT",
            "cert_days_remaining": 60,
            "hsts_present": True,
            "hsts_header": "max-age=31536000; includeSubDomains; preload",
            "http_to_https_redirect": True,
        }
        clear_sig = summarise_tls_hygiene(base, "https://acmecorp.example")
        self.assertEqual(clear_sig["status"], "clear")
        self.assertTrue(clear_sig["details"]["hsts_preload"])

        watch_sig = summarise_tls_hygiene({**base, "hsts_present": False, "hsts_header": None}, "https://acmecorp.example")
        self.assertEqual(watch_sig["status"], "watch")

        alert_sig = summarise_tls_hygiene({**base, "tls_version": "TLSv1.1"}, "https://acmecorp.example")
        self.assertEqual(alert_sig["status"], "alert")

        expired_sig = summarise_tls_hygiene({**base, "cert_days_remaining": -2}, "https://acmecorp.example")
        self.assertEqual(expired_sig["status"], "alert")

        missing_sig = summarise_tls_hygiene({"error": "timeout"}, "https://acmecorp.example")
        self.assertEqual(missing_sig["status"], "ask_vendor")


class TestStatusIncidents(unittest.TestCase):
    def test_12m_count_and_rough_mttr_calculation(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
        payload = {
            "page": {"name": "Acme Status", "url": "https://status.acmecorp.example"},
            "incidents": [
                {
                    "name": "API Latency",
                    "status": "resolved",
                    "impact": "minor",
                    "created_at": "2026-12-01T10:00:00Z",
                    "resolved_at": "2026-12-01T10:30:00Z",  # 30 min
                },
                {
                    "name": "DB Failover",
                    "status": "resolved",
                    "impact": "major",
                    "created_at": "2026-08-15T08:00:00Z",
                    "resolved_at": "2026-08-15T09:30:00Z",  # 90 min
                },
                {
                    "name": "Historic 2024 Outage",
                    "status": "resolved",
                    "impact": "critical",
                    "created_at": "2024-06-01T00:00:00Z",
                    "resolved_at": "2024-06-01T05:00:00Z",  # > 12m ago, excluded
                },
            ],
        }
        res = analyse_statuspage_incidents(payload, "https://status.acmecorp.example/api/v2/incidents.json", now=now)
        self.assertEqual(res["incidents_last_12m"], 2)
        self.assertEqual(res["incidents_last_90d"], 1)
        self.assertEqual(res["major_or_critical_12m"], 1)
        self.assertEqual(res["rough_mttr_median_minutes"], 60.0)
        self.assertEqual(res["mttr_sample_size"], 2)

    def test_status_origin_discovery_ignores_third_party_status_links(self) -> None:
        html = (
            '<a href="https://status.stripe.com">Stripe Status</a>'
            '<a href="https://www.acmecorp-status.com">Our Status</a>'
        )
        origins = _discover_status_origins("acmecorp.example", None, None, html)
        self.assertNotIn("https://status.stripe.com", origins)
        self.assertIn("https://www.acmecorp-status.com", origins)


class TestIcsAdvisories(unittest.TestCase):
    def test_parse_and_match_ot_vs_non_ot(self) -> None:
        items = parse_ics_advisories_xml(_FIXTURE_ICS_XML)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["max_cvss"], 9.8)
        self.assertEqual(items[0]["cves"], ["CVE-2026-44444"])

        ot_hits = match_ics_advisories(items, "AcmeCorp", "acmecorp.example")
        self.assertEqual(len(ot_hits), 1)
        self.assertEqual(ot_hits[0]["link"], "https://www.cisa.gov/news-events/ics-advisories/icsa-26-300-01")

        saas_hits = match_ics_advisories(items, "Plausible", "plausible.io")
        self.assertEqual(saas_hits, [])


class TestHibpWrapper(unittest.TestCase):
    def test_wraps_not_queried_no_match_unavailable_and_match(self) -> None:
        unqueried = wrap_hibp_breach_history(None)
        self.assertEqual(unqueried["status"], "ask_vendor")
        self.assertEqual(unqueried["details"]["reason"], "not_queried")
        self.assertEqual(unqueried["details"]["licence_url"], HIBP_LICENCE_URL)

        no_match = wrap_hibp_breach_history(
            {
                "provider": "Have I Been Pwned",
                "provider_url": HIBP_PROVIDER_URL,
                "licence_url": HIBP_LICENCE_URL,
                "source_url": HIBP_CATALOGUE_URL,
                "domain": "acmecorp.example",
                "status": "ASK_VENDOR",
                "reason": "no_verified_match",
                "catalogue_size": 1067,
                "matches": [],
            }
        )
        self.assertEqual(no_match["status"], "ask_vendor")
        self.assertEqual(no_match["confidence"], "medium")
        self.assertEqual(no_match["details"]["catalogue_size"], 1067)

        matched = wrap_hibp_breach_history(
            {
                "provider": "Have I Been Pwned",
                "provider_url": HIBP_PROVIDER_URL,
                "licence_url": HIBP_LICENCE_URL,
                "source_url": HIBP_CATALOGUE_URL,
                "domain": "acmecorp.example",
                "status": "REVIEW",
                "reason": "verified_domain_match",
                "catalogue_size": 1067,
                "matches": [{"name": "Acme2023", "breach_date": "2023-05-01", "source_url": HIBP_CATALOGUE_URL}],
            }
        )
        self.assertEqual(matched["status"], "alert")
        self.assertEqual(matched["confidence"], "high")
        self.assertIn("Acme2023", matched["summary"])


class TestRegulatoryActions(unittest.TestCase):
    def test_edpb_parse_match_and_suppress_non_enforcement(self) -> None:
        items = parse_edpb_rss_xml(_FIXTURE_EDPB_XML)
        self.assertEqual(len(items), 2)

        hits = match_regulatory_items(items, "AcmeCorp", "acmecorp.example")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["link"], "https://www.edpb.europa.eu/news/news/2026/acmecorp-fine_en")

        # "linear" appears in a non-enforcement guidelines title -> must not match
        no_hits = match_regulatory_items(items, "Linear", "linear.app")
        self.assertEqual(no_hits, [])


class TestCollectIntelligenceOfflineEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        clear_feed_caches(clear_disk=False)

    def test_full_offline_contract_and_feed_cache(self) -> None:
        kev_calls = 0

        def fake_http(url, **kwargs):
            nonlocal kev_calls
            if url == CISA_KEV_URL:
                kev_calls += 1
                return 200, json.dumps(_FIXTURE_KEV).encode(), url, {}
            if url == CISA_ICS_FEED_URL:
                return 200, _FIXTURE_ICS_XML, url, {}
            if url == EDPB_RSS_URL:
                return 200, _FIXTURE_EDPB_XML, url, {}
            if url.endswith("/.well-known/security.txt"):
                return 200, b"Contact: security@acmecorp.example\nExpires: 2028-01-01T00:00:00Z\n", url, {}
            if url.endswith("/api/v2/incidents.json"):
                body = json.dumps(
                    {
                        "page": {"name": "AcmeCorp", "url": "https://status.acmecorp.example"},
                        "incidents": [
                            {
                                "name": "Minor glitch",
                                "status": "resolved",
                                "impact": "minor",
                                "created_at": "2026-12-20T10:00:00Z",
                                "resolved_at": "2026-12-20T10:20:00Z",
                            }
                        ],
                    }
                ).encode()
                return 200, body, url, {}
            if url.startswith("https://cloudflare-dns.com/dns-query"):
                if "_dmarc." in url:
                    return 200, json.dumps({"Status": 0, "Answer": [{"data": '"v=DMARC1; p=reject; rua=mailto:d@acmecorp.example"'}]}).encode(), url, {}
                if "type=TXT" in url and "_mta-sts" not in url and "_smtp" not in url and "_bimi" not in url:
                    return 200, json.dumps({"Status": 0, "Answer": [{"data": '"v=spf1 -all"'}]}).encode(), url, {}
                if "do=1" in url:
                    return 200, json.dumps({"Status": 0, "AD": True, "Answer": [{"type": 1, "data": "203.0.113.1"}]}).encode(), url, {}
                return 200, json.dumps({"Status": 3}).encode(), url, {}
            if url == "https://acmecorp.example":
                return 200, b'<html><a href="https://status.acmecorp.example">Status</a></html>', url, {}
            return 404, b"", url, {}

        tls_fixture = {
            "host": "acmecorp.example",
            "url": "https://acmecorp.example",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "cert_issuer": "ISRG",
            "cert_days_remaining": 75,
            "hsts_present": True,
            "hsts_header": "max-age=31536000",
            "http_to_https_redirect": True,
        }

        with TemporaryDirectory() as tmpdir, patch(
            "supplier_triage.intelligence._CACHE_DIR", Path(tmpdir)
        ), patch("supplier_triage.intelligence._http_request", side_effect=fake_http):
            clear_feed_caches(clear_disk=False)
            res1 = collect_intelligence("AcmeCorp", "https://acmecorp.example", tls_posture=tls_fixture)
            res2 = collect_intelligence("AcmeCorp", "https://acmecorp.example", tls_posture=tls_fixture)

        self.assertEqual(kev_calls, 1)  # Shared CISA KEV feed was cached on second call
        for res in (res1, res2):
            self.assertEqual(res["score_mode"], "unscored_by_default")
            self.assertEqual([s["id"] for s in res["signals"]], list(SIGNAL_IDS))
            for sig in res["signals"]:
                self.assertEqual(
                    set(sig.keys()),
                    {"id", "label", "status", "summary", "url", "checked_at", "confidence", "details"},
                )
                self.assertIn(sig["status"], VALID_SIGNAL_STATUSES)
                self.assertIn(sig["confidence"], VALID_CONFIDENCES)
                self.assertTrue(sig["url"].startswith("https://"), sig)
                self.assertTrue(sig["summary"])
        by_id = {s["id"]: s for s in res1["signals"]}
        self.assertEqual(by_id["kev_exposure"]["status"], "alert")
        self.assertEqual(by_id["ics_advisories"]["status"], "alert")
        self.assertEqual(by_id["regulatory_actions"]["status"], "alert")
        self.assertEqual(by_id["security_txt"]["status"], "clear")
        self.assertEqual(by_id["email_security"]["status"], "clear")
        self.assertEqual(by_id["tls_hygiene"]["status"], "clear")
        self.assertEqual(by_id["status_incidents"]["status"], "clear")
        self.assertEqual(by_id["hibp_breaches"]["status"], "ask_vendor")

    def test_regulatory_actions_no_match_cites_ico_portal_and_extracted_refs(self) -> None:
        from supplier_triage.intelligence import _check_regulatory_actions

        doc = FetchedDocument(
            requested_url="https://otherco.example/privacy",
            final_url="https://otherco.example/privacy",
            http_status=200,
            outcome="ok",
            category="Privacy & DPA",
            extracted_text="We are registered with the UK Information Commissioner (ICO) under reference ZA123456.",
        )
        with TemporaryDirectory() as tmpdir, patch(
            "supplier_triage.intelligence._CACHE_DIR", Path(tmpdir)
        ), patch("supplier_triage.intelligence._http_request", return_value=(200, _FIXTURE_EDPB_XML, EDPB_RSS_URL, {})):
            clear_feed_caches(clear_disk=False)
            sig = _check_regulatory_actions("OtherCo", "otherco.example", [doc], timeout=2.0)

        self.assertEqual(sig["status"], "ask_vendor")
        self.assertEqual(sig["url"], UK_ICO_ENFORCEMENT_URL)
        self.assertIn("ZA123456", sig["summary"])
        self.assertEqual(len(sig["details"]["uk_ico_registrations_cited"]), 1)

