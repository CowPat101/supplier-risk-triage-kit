"""Unit tests for deep public discovery parsers, accuracy guards, provenance, and freshness."""

from __future__ import annotations

from datetime import datetime, timezone
import unittest
from unittest.mock import patch

from supplier_triage.discovery import (
    extract_bug_bounty_links,
    extract_github_targets,
    extract_named_subprocessors,
    extract_policy_freshness,
    extract_uk_company_numbers,
    filter_high_signal_subdomains,
    parse_companies_house_html,
    parse_dns_posture,
    parse_policy_date_from_text,
    parse_statuspage_payloads,
    probe_statuspage_api,
)
from supplier_triage.engine import run_triage
from supplier_triage.evaluator import classify_claim_polarity, evaluate_all_checks
from supplier_triage.models import FetchedDocument
from supplier_triage.renderer import render_html, render_markdown
from supplier_triage.rubric import load_rubric


def _doc(
    url: str,
    text: str,
    *,
    category: str = "Trust & Security",
    title: str = "Test Page",
    discovery_source: str = "nav/footer",
    platform_tag: str = "",
    is_pdf: bool = False,
    links: list[tuple[str, str, bool]] | None = None,
) -> FetchedDocument:
    return FetchedDocument(
        requested_url=url,
        final_url=url,
        http_status=200,
        outcome="ok",
        category=category,
        content_type="application/pdf" if is_pdf else "text/html",
        title=title,
        extracted_text=text,
        char_count=len(text),
        fetched_at_london="2026-12-28 21:15 GMT",
        is_pdf=is_pdf,
        platform_tag=platform_tag,
        discovery_source=discovery_source,
        discovered_links=links or [],
    )


class TestDeepDiscoveryParsers(unittest.TestCase):
    def test_parse_dns_posture_extracts_dmarc_spf_caa_and_txt_signals(self) -> None:
        posture = parse_dns_posture(
            domain="example-saas.io",
            txt_records=[
                "v=spf1 include:_spf.google.com -all",
                "vanta-verification=abc123",
                "okta-verification=xyz789",
                "MS=ms43041516",
                "stripe-verification=deadbeef",
            ],
            dmarc_records=[
                "v=DMARC1; p=reject; rua=mailto:dmarc@example-saas.io; pct=100",
            ],
            caa_records=[
                '0 issue "letsencrypt.org"',
                '0 issuewild "digicert.com"',
            ],
            mx_records=[
                "1 aspmx.l.google.com.",
            ],
        )
        self.assertTrue(posture["spf_present"])
        self.assertEqual(posture["spf_policy"], "hardfail (-all)")
        self.assertTrue(posture["dmarc_present"])
        self.assertEqual(posture["dmarc_policy"], "reject")
        self.assertTrue(posture["dmarc_reporting"])
        self.assertTrue(posture["caa_present"])
        self.assertIn("letsencrypt.org", posture["caa_issuers"])
        self.assertIn("aspmx.l.google.com", posture["mx_hosts"])
        self.assertIn("Vanta (DNS TXT)", posture["txt_signals"])
        self.assertIn("Okta (DNS TXT)", posture["txt_signals"])
        self.assertIn("Microsoft 365 (DNS TXT)", posture["txt_signals"])
        self.assertIn("Stripe (DNS TXT)", posture["txt_signals"])

    def test_filter_high_signal_subdomains_keeps_high_signal_only(self) -> None:
        raw_names = [
            "example.io",
            "www.example.io",
            "*.example.io",
            "trust.example.io",
            "security.example.io",
            "status.example.io",
            "privacy.example.io",
            "deep.nested.staging.example.io",
            "marketing-promo-2026.example.io",
            "otherdomain.com",
            "*.compliance.example.io",
        ]
        filtered = filter_high_signal_subdomains(raw_names, "example.io")
        self.assertIn("trust.example.io", filtered)
        self.assertIn("security.example.io", filtered)
        self.assertIn("status.example.io", filtered)
        self.assertIn("privacy.example.io", filtered)
        self.assertIn("compliance.example.io", filtered)
        self.assertNotIn("www.example.io", filtered)
        self.assertNotIn("marketing-promo-2026.example.io", filtered)
        self.assertNotIn("deep.nested.staging.example.io", filtered)

    def test_parse_statuspage_payloads_counts_recent_incidents(self) -> None:
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT12:00:00Z")
        summary = {
            "page": {"name": "Acme Cloud", "url": "https://status.acme.io"},
            "status": {"indicator": "none", "description": "All Systems Operational"},
            "components": [{"id": "1"}, {"id": "2"}, {"id": "3"}],
        }
        incidents = {
            "incidents": [
                {
                    "name": "Elevated API latency in EU-West",
                    "status": "resolved",
                    "impact": "minor",
                    "created_at": now_iso,
                },
                {
                    "name": "Legacy DB maintenance",
                    "status": "resolved",
                    "impact": "none",
                    "created_at": "2022-01-10T09:00:00Z",
                },
            ]
        }
        info = parse_statuspage_payloads(summary, incidents, "https://status.acme.io/api/v2/summary.json")
        self.assertEqual(info["page_name"], "Acme Cloud")
        self.assertEqual(info["indicator"], "none")
        self.assertEqual(info["component_count"], 3)
        self.assertEqual(info["total_incidents_listed"], 2)
        self.assertEqual(info["incidents_last_90d"], 1)
        self.assertEqual(info["latest_incident"]["name"], "Elevated API latency in EU-West")

    def test_uk_companies_house_extraction_and_html_parsing(self) -> None:
        docs = [
            _doc(
                "https://acme-uk.co.uk/privacy",
                "Acme UK Ltd is registered in Scotland, Company Registration No: SC654321. "
                "Dummy number Company No: 00000000 should be ignored.",
                category="Privacy & DPA",
            )
        ]
        refs = extract_uk_company_numbers(docs)
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0]["company_number"], "SC654321")
        uk_footer_refs = extract_uk_company_numbers([
            _doc("https://ukco.co.uk/", "Registered in England and Wales (Company No. 09446231).")
        ])
        self.assertEqual(uk_footer_refs[0]["company_number"], "09446231")

        sample_html = """
        <html><body>
          <h1 class="heading-xlarge">ACME UK LIMITED</h1>
          <dd id="company-status">Active</dd>
          <dd id="company-type">Private limited Company</dd>
          <dd id="company-creation-date">14 March 2019</dd>
          <p>Next accounts overdue</p>
        </body></html>
        """
        ent = parse_companies_house_html(
            sample_html,
            "SC654321",
            "https://find-and-update.company-information.service.gov.uk/company/SC654321",
            "https://acme-uk.co.uk/privacy",
        )
        self.assertEqual(ent["company_name"], "ACME UK LIMITED")
        self.assertEqual(ent["company_status"], "Active")
        self.assertEqual(ent["incorporated_on"], "14 March 2019")
        self.assertTrue(ent["accounts_overdue"])
        self.assertFalse(ent["confirmation_overdue"])

    def test_github_targets_and_bug_bounty_extraction(self) -> None:
        docs = [
            _doc(
                "https://acme.io/",
                "Report bugs via https://hackerone.com/acme-security or our security page.",
                links=[
                    ("https://github.com/features", "Features", True),
                    ("https://github.com/acme-hq/core", "GitHub", True),
                    ("https://bugcrowd.com/acme-bounty", "Bugcrowd", False),
                ],
            )
        ]
        targets = extract_github_targets(docs)
        self.assertEqual(targets, [("acme-hq", "core")])
        bb = extract_bug_bounty_links(docs)
        platforms = {x["platform"] for x in bb}
        self.assertEqual(platforms, {"HackerOne", "Bugcrowd"})

    def test_named_subprocessor_extraction_splits_ai_and_infra(self) -> None:
        docs = [
            _doc(
                "https://acme.io/subprocessors",
                "Current Subprocessors: Amazon Web Services (AWS) for EU hosting, Cloudflare for CDN, "
                "Stripe for billing, OpenAI and Anthropic for AI assistant inference.",
                category="Subprocessors",
                title="Subprocessors",
            )
        ]
        sp = extract_named_subprocessors(docs)
        ai_names = [x["name"] for x in sp["ai"]]
        infra_names = [x["name"] for x in sp["infrastructure"]]
        self.assertIn("OpenAI", ai_names)
        self.assertIn("Anthropic", ai_names)
        self.assertIn("Amazon Web Services (AWS)", infra_names)
        self.assertIn("Cloudflare", infra_names)
        self.assertIn("Stripe", infra_names)

    def test_policy_date_freshness_and_staleness_flag(self) -> None:
        ref_now = datetime(2026, 12, 28, tzinfo=timezone.utc)
        fresh = parse_policy_date_from_text("Privacy Policy. Last updated: 15 October 2026.", now=ref_now)
        self.assertIsNotNone(fresh)
        self.assertEqual(fresh["date_iso"], "2026-10-15")
        self.assertFalse(fresh["stale"])

        stale = parse_policy_date_from_text("Data Processing Addendum. Effective date: March 1, 2023.", now=ref_now)
        self.assertIsNotNone(stale)
        self.assertEqual(stale["date_iso"], "2023-03-01")
        self.assertTrue(stale["stale"])
        self.assertGreater(stale["age_months"], 24)


class TestAccuracyGuardsAndProvenance(unittest.TestCase):
    def setUp(self) -> None:
        self.rubric = load_rubric()

    def test_negation_guard_downgrades_negated_soc2_and_sso_to_red(self) -> None:
        docs = [
            _doc(
                "https://startup.example/security",
                "We do not currently have SOC 2 Type II certification or ISO 27001 accreditation. "
                "SAML SSO is not supported on any plan today.",
                category="Trust & Security",
                title="Security FAQ",
            )
        ]
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, docs, ai_applicable=False)}
        self.assertEqual(findings["C01"].status, "RED")
        self.assertIn("[Negation guard]", findings["C01"].summary)
        self.assertEqual(findings["C05"].status, "RED")
        self.assertIn("[Negation guard]", findings["C05"].summary)

    def test_roadmap_guard_downgrades_planned_capabilities_to_amber(self) -> None:
        docs = [
            _doc(
                "https://startup.example/security",
                "SAML SSO and SCIM role-based access control are coming soon on our roadmap for Q3 2027.",
                category="Trust & Security",
                title="Security Roadmap",
            )
        ]
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, docs, ai_applicable=False)}
        self.assertEqual(findings["C05"].status, "AMBER")
        self.assertIn("[Roadmap guard]", findings["C05"].summary)

    def test_positive_privacy_negation_in_c12_remains_green(self) -> None:
        docs = [
            _doc(
                "https://ai-vendor.example/privacy",
                "We do not train our AI models on customer data by default.",
                category="AI Governance",
                title="AI Privacy",
            )
        ]
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, docs, ai_applicable=True)}
        self.assertEqual(findings["C12"].status, "GREEN")

    def test_provenance_tiers_and_stale_policy_rendering(self) -> None:
        docs = [
            _doc(
                "https://vendor.example/",
                "Live TLS inspection for https://vendor.example/: TLSv1.3 verified; HSTS enabled.",
                category="Trust & Security",
                title="Live TLS Posture",
                discovery_source="tls_probe",
            ),
            _doc(
                "https://vendor.example/privacy",
                "Privacy Policy. Last updated: January 10, 2022. "
                "We offer a GDPR and UK GDPR Data Processing Addendum (DPA) with Standard Contractual Clauses (SCCs) "
                "and UK IDTA for international transfers.",
                category="Privacy & DPA",
                title="Privacy Policy",
            ),
            _doc(
                "https://vendor.example/subprocessors",
                "Our subprocessor list includes Amazon Web Services (AWS) and OpenAI. "
                "We provide 30 days prior notice of any subprocessor changes with a right to object.",
                category="Subprocessors",
                title="Subprocessors",
            ),
        ]
        res = run_triage(
            "https://vendor.example",
            vendor_name="Vendor Example",
            ai_applicable=True,
            prefetched_documents=docs,
        )
        by_id = {f.check_id: f for f in res.findings}
        self.assertEqual(by_id["C06"].provenance, "Verified Primary")
        self.assertEqual(by_id["C03"].provenance, "Stated Policy")
        self.assertIn("Stale policy warning", by_id["C03"].freshness_note)
        self.assertEqual(by_id["C11"].status, "GREEN")
        self.assertIn("OpenAI", by_id["C11"].summary)
        self.assertEqual(by_id["C18"].status, "GREEN")
        self.assertIn("OpenAI", by_id["C18"].summary)

        md = render_markdown(res)
        html_out = render_html(res)
        self.assertIn("Named Subprocessors", md)
        self.assertIn("Policy Freshness Warning (>24m)", md)
        self.assertIn("Verified Primary", md)
        self.assertIn("Verified Primary", html_out)

class TestDiscoverySsrfGuard(unittest.TestCase):
    def test_statuspage_probe_does_not_open_non_public_targets(self) -> None:
        for target in ("http://127.0.0.1/status", "http://169.254.169.254/status", "https://status.internal/"):
            with patch("urllib.request.urlopen") as urlopen_mock, patch("urllib.request.build_opener") as opener_mock:
                info, doc = probe_statuspage_api(target)
                urlopen_mock.assert_not_called()
                opener_mock.assert_not_called()
            self.assertEqual(info, {})
            self.assertIsNone(doc)


if __name__ == "__main__":
    unittest.main()
