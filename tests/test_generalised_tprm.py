"""Unit and integration tests for generalised UK/EU enterprise, SMB & PDF TPRM upgrades."""

from __future__ import annotations

import io
import unittest
from unittest.mock import patch
import urllib.error
import zlib

from supplier_triage.collector import (
    collect_vendor_evidence,
    extract_uk_ico_registrations,
    filter_garbled_text,
    inspect_pdf_bytes,
    is_garbled_text_line,
    rank_sitemap_urls_diverse,
)
from supplier_triage.engine import run_triage
from supplier_triage.evaluator import detect_data_sensitivity_signals, evaluate_all_checks
from supplier_triage.models import FetchedDocument, TriageRequest
from supplier_triage.renderer import render_html, render_markdown
from supplier_triage.rubric import compute_tier, load_rubric


class _FakeResp:
    def __init__(self, url: str, status: int, content_type: str, body: bytes) -> None:
        self._url = url
        self.status = status
        self.headers = {"Content-Type": content_type, "Content-Encoding": ""}
        self._bio = io.BytesIO(body)

    def geturl(self) -> str:
        return self._url

    def read(self, amt: int = -1) -> bytes:
        return self._bio.read(amt)

    def __enter__(self) -> _FakeResp:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _doc(
    url: str,
    text: str,
    *,
    title: str = "",
    category: str = "Trust & Security",
    is_pdf: bool = False,
) -> FetchedDocument:
    return FetchedDocument(
        requested_url=url,
        final_url=url,
        http_status=200,
        outcome="ok",
        category=category,
        title=title,
        extracted_text=text,
        char_count=len(text),
        fetched_at_london="2026-12-28 19:35 GMT",
        is_pdf=is_pdf,
    )


class TestGeneralisedTPRMUpgrades(unittest.TestCase):
    def setUp(self) -> None:
        self.rubric = load_rubric()

    def test_prefix_diverse_sitemap_ranking_caps_marketing_pages(self) -> None:
        urls = [
            f"https://contractor.co.uk/news-and-projects/news/compliance-award-{i}"
            for i in range(40)
        ] + [
            f"https://contractor.co.uk/services/heating-compliance-{i}"
            for i in range(15)
        ] + [
            "https://contractor.co.uk/reporting-hub/",
            "https://contractor.co.uk/reporting-hub/accreditations/iso-27001/",
            "https://contractor.co.uk/reporting-hub/accreditations/cyber-essentials/",
            "https://contractor.co.uk/group-policies/privacy-notice/",
            "https://contractor.co.uk/about-us/accreditations/",
            "https://contractor.co.uk/about-us/sustainability/esg/",
        ]
        ranked = rank_sitemap_urls_diverse(urls, "contractor.co.uk", max_results=40)
        ranked_urls = [u for _, u in ranked]

        # Governance & accreditation pages must appear at the very top
        top_10 = ranked_urls[:10]
        self.assertIn("https://contractor.co.uk/reporting-hub/accreditations/iso-27001/", top_10)
        self.assertIn("https://contractor.co.uk/reporting-hub/accreditations/cyber-essentials/", top_10)
        self.assertIn("https://contractor.co.uk/group-policies/privacy-notice/", top_10)
        self.assertIn("https://contractor.co.uk/about-us/accreditations/", top_10)

        # Editorial / marketing prefixes must be strictly capped (at most 1 each)
        news_count = sum(1 for u in ranked_urls if "/news-and-projects/" in u)
        svc_count = sum(1 for u in ranked_urls if "/services/" in u)
        self.assertLessEqual(news_count, 1)
        self.assertLessEqual(svc_count, 1)

    def test_garbled_pdf_stream_rejected_and_no_false_sso_hit(self) -> None:
        garbled_sample = (
            "a s s o q x m k p r t z w\n"
            "xK#9sSo!vQ@mZ^pL&nR%tY\n"
            "\ufffd\ufffd sso \ufffd\ufffd\n"
            "Our organisation maintains ISO/IEC 27001 controls and annual business continuity testing."
        )
        self.assertTrue(is_garbled_text_line("a s s o q x m k p r t z w"))
        self.assertTrue(is_garbled_text_line("xK#9sSo!vQ@mZ^pL&nR%tY"))
        cleaned = filter_garbled_text(garbled_sample)
        self.assertNotIn("sSo", cleaned)
        self.assertNotIn("a s s o", cleaned)
        self.assertIn("ISO/IEC 27001 controls", cleaned)

        # Also test full PDF inspection with garbled stream + valid stream
        stream_bad = b"BT (xK#9 sso !@# ^&* qz xk) Tj ET"
        stream_good = b"BT (We operate documented Business Continuity and Disaster Recovery procedures across all sites.) Tj ET"
        pdf_bytes = (
            b"%PDF-1.7\n"
            b"1 0 obj << /Filter /FlateDecode >> stream\n"
            + zlib.compress(stream_bad)
            + b"\nendstream endobj\n"
            b"2 0 obj << /Filter /FlateDecode >> stream\n"
            + zlib.compress(stream_good)
            + b"\nendstream endobj\n%%EOF"
        )
        with patch("supplier_triage.collector._extract_pdf_text_pdftotext", return_value=None):
            _, extracted = inspect_pdf_bytes(pdf_bytes, "https://contractor.co.uk/esg-report.pdf")
        self.assertIn("Business Continuity and Disaster Recovery", extracted)
        self.assertNotIn("xK#9", extracted)

        doc = _doc("https://contractor.co.uk/esg-report.pdf", extracted, category="Trust & Security", is_pdf=True)
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, [doc], ai_applicable=False)}
        self.assertEqual(findings["C05"].status, "ASK_VENDOR")
        self.assertEqual(findings["C07"].status, "AMBER")

    def test_check_specific_source_attribution_c01_vs_ico_and_c03_vs_iso9001(self) -> None:
        ico_page = _doc(
            "https://contractor.co.uk/reporting-hub/accreditations/ico/",
            "ICO Registration ZA150588. See also our other accreditations including ISO 27001 and Cyber Essentials.",
            title="ICO Registration",
            category="Privacy & DPA",
        )
        iso27001_page = _doc(
            "https://contractor.co.uk/reporting-hub/accreditations/iso-27001/",
            "We hold ISO/IEC 27001 information security management certification across our core UK operations.",
            title="ISO 27001 Accreditation",
            category="Certifications & ISO",
        )
        iso9001_page = _doc(
            "https://contractor.co.uk/reporting-hub/accreditations/iso-9001/",
            "ISO 9001 Quality Management. This site complies with UK GDPR cookie rules.",
            title="ISO 9001",
            category="Certifications & ISO",
        )
        privacy_page = _doc(
            "https://contractor.co.uk/group-policies/privacy-notice/",
            "Privacy Notice under UK GDPR and Data Protection Act 2018. We act as a data processor under Article 28 of the UK GDPR.",
            title="Privacy Notice",
            category="Privacy & DPA",
        )

        # Put unrelated pages first to ensure relevance ranking overrides fetch order
        findings = {
            f.check_id: f
            for f in evaluate_all_checks(
                self.rubric,
                [ico_page, iso9001_page, iso27001_page, privacy_page],
                ai_applicable=False,
            )
        }
        # C01 must cite ISO 27001 page, NEVER the ICO page
        self.assertEqual(findings["C01"].source_urls[0], "https://contractor.co.uk/reporting-hub/accreditations/iso-27001/")
        self.assertNotIn("https://contractor.co.uk/reporting-hub/accreditations/ico/", findings["C01"].source_urls)

        # C03 must cite Privacy Notice, NEVER ISO 9001
        self.assertEqual(findings["C03"].source_urls[0], "https://contractor.co.uk/group-policies/privacy-notice/")
        self.assertNotIn("https://contractor.co.uk/reporting-hub/accreditations/iso-9001/", findings["C03"].source_urls)

    def test_self_claimed_iso_is_amber_with_certificate_verification_question(self) -> None:
        self_claimed_doc = _doc(
            "https://contractor.co.uk/accreditations/iso-27001/",
            "We are proud to maintain ISO/IEC 27001 and Cyber Essentials accreditation for our business.",
            title="ISO 27001",
            category="Certifications & ISO",
        )
        result = run_triage(
            "https://contractor.co.uk",
            vendor_name="Contractor Ltd",
            ai_applicable=False,
            prefetched_documents=[self_claimed_doc],
        )
        c01 = next(f for f in result.findings if f.check_id == "C01")
        self.assertEqual(c01.status, "AMBER")
        self.assertIn("Self-claimed", c01.summary)
        self.assertIn("ISO/IEC 27001", c01.detected_items)
        self.assertIn("Cyber Essentials", c01.detected_items)

        c01_q = next((q for q in result.follow_up_questions if q.check_id == "C01"), None)
        self.assertIsNotNone(c01_q)
        self.assertIn("certificate PDF", c01_q.question)
        self.assertIn("expiry date", c01_q.question)

    def test_verified_iso_with_registrar_and_cert_number_is_green(self) -> None:
        verified_doc = _doc(
            "https://verified.co.uk/security",
            "Verified Ltd holds ISO/IEC 27001 certification (Certificate No. IS 712345) audited by BSI, valid until 15 March 2028.",
            title="Security & Certifications",
            category="Certifications & ISO",
        )
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, [verified_doc], ai_applicable=False)}
        self.assertEqual(findings["C01"].status, "GREEN")

    def test_article28_and_special_category_auto_escalates_tier3_to_tier2(self) -> None:
        privacy_doc = _doc(
            "https://contractor.co.uk/group-policies/privacy-notice/",
            (
                "We process special category personal data including health information for vulnerable residents "
                "and act as a data processor under Article 28 of the UK GDPR on behalf of housing associations."
            ),
            title="Privacy Notice",
            category="Privacy & DPA",
        )
        reasons, urls = detect_data_sensitivity_signals([privacy_doc])
        self.assertGreaterEqual(len(reasons), 2)
        self.assertEqual(urls, ["https://contractor.co.uk/group-policies/privacy-notice/"])

        tier = compute_tier(
            sensitive_data=False,
            autonomous_writes=False,
            rubric=self.rubric,
            sensitivity_signals=(reasons, urls),
        )
        self.assertEqual(tier.level, 2)
        self.assertTrue(tier.auto_escalated)
        self.assertIn("Auto-escalated", tier.rationale)

        # Negative statement must NOT falsely escalate
        neg_doc = _doc(
            "https://minimal.io/privacy",
            "We do not collect personal data and we do not process special category data.",
            title="Privacy Policy",
            category="Privacy & DPA",
        )
        neg_reasons, _ = detect_data_sensitivity_signals([neg_doc])
        self.assertEqual(neg_reasons, [])

    def test_uk_ico_registration_extraction_and_rendering(self) -> None:
        docs = [
            _doc(
                "https://contractor.co.uk/group-policies/privacy-notice/",
                "We are registered with the Information Commissioner's Office (ICO) under registration number ZA150588.",
                title="Privacy Notice",
                category="Privacy & DPA",
            )
        ]
        regs = extract_uk_ico_registrations(docs)
        self.assertEqual(len(regs), 1)
        self.assertEqual(regs[0]["reference"], "ZA150588")
        self.assertEqual(regs[0]["register_url"], "https://ico.org.uk/ESDWebPages/Entry/ZA150588")

        result = run_triage(
            "https://contractor.co.uk",
            vendor_name="Contractor Ltd",
            ai_applicable=False,
            prefetched_documents=docs,
        )
        self.assertEqual(len(result.uk_ico_registrations), 1)
        md = render_markdown(result)
        html_out = render_html(result)
        self.assertIn("ZA150588", md)
        self.assertIn("https://ico.org.uk/ESDWebPages/Entry/ZA150588", md)
        self.assertIn("ICO ZA150588", html_out)

    def test_governance_hub_follows_accreditation_and_pdf_links(self) -> None:
        def _mock_open(req, timeout=6.0, context=None):
            url = req.full_url
            routes = {
                "https://ukfirm.co.uk": (
                    200,
                    "text/html; charset=utf-8",
                    b"<html><head><title>UK Firm</title></head><body><p>Welcome to UK Firm delivering public services across the UK.</p>"
                    b"<footer><a href='/reporting-hub/'>Reporting Hub</a><a href='/group-policies/privacy-notice/'>Privacy Notice</a></footer></body></html>",
                ),
                "https://ukfirm.co.uk/robots.txt": (200, "text/plain", b"User-agent: *\nAllow: /\n"),
                "https://ukfirm.co.uk/reporting-hub": (
                    200,
                    "text/html; charset=utf-8",
                    b"<html><head><title>Reporting Hub</title></head><body><p>Access our group accreditations, ESG reports, and governance policies.</p>"
                    b"<a href='/reporting-hub/iso-27001/'>ISO 27001 Information Security</a>"
                    b"<a href='/media/business-continuity-policy-2025.pdf'>Business Continuity Policy PDF</a></body></html>",
                ),
                "https://ukfirm.co.uk/group-policies/privacy-notice": (
                    200,
                    "text/html; charset=utf-8",
                    b"<html><head><title>Privacy Notice</title></head><body><p>Registered with the ICO under ZA998877. We act as a data processor under Article 28 of the UK GDPR.</p></body></html>",
                ),
                "https://ukfirm.co.uk/reporting-hub/iso-27001": (
                    200,
                    "text/html; charset=utf-8",
                    b"<html><head><title>ISO 27001</title></head><body><h1>ISO 27001 Information Security Management</h1>"
                    b"<p>UK Firm maintains ISO/IEC 27001 certification across core IT operations, data governance, and service delivery teams.</p></body></html>",
                ),
                "https://ukfirm.co.uk/media/business-continuity-policy-2025.pdf": (
                    200,
                    "application/pdf",
                    b"%PDF-1.7\n1 0 obj << /Title (Business Continuity Policy 2025) /Type /Page >> endobj\n"
                    b"2 0 obj << /Filter /FlateDecode >> stream\n"
                    + zlib.compress(b"BT (Our Business Continuity plan and Cyber Essentials Plus certification protect client systems.) Tj ET")
                    + b"\nendstream endobj\n%%EOF",
                ),
            }
            norm = url.rstrip("/")
            if norm in routes:
                st, ct, body = routes[norm]
                return _FakeResp(url, st, ct, body)
            raise urllib.error.HTTPError(url, 404, "Not Found", hdrs={}, fp=None)

        req = TriageRequest(vendor_name="UK Firm", vendor_url="https://ukfirm.co.uk")
        with (
            patch("urllib.request.urlopen", side_effect=_mock_open),
            patch("supplier_triage.collector._extract_pdf_text_pdftotext", return_value=None),
        ):
            docs, _ = collect_vendor_evidence(req, max_pages=16, timeout=4.0, time_budget=10.0, include_nvd=False, include_tls=False)

        ok_urls = {d.final_url.rstrip("/") for d in docs if d.outcome == "ok"}
        self.assertIn("https://ukfirm.co.uk/reporting-hub", ok_urls)
        self.assertIn("https://ukfirm.co.uk/reporting-hub/iso-27001", ok_urls)
        self.assertIn("https://ukfirm.co.uk/media/business-continuity-policy-2025.pdf", ok_urls)


if __name__ == "__main__":
    unittest.main()
