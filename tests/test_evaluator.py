"""Unit tests for the 18-check evaluator, false-positive guards, --no-ai, and Ask Vendor fallback."""

from __future__ import annotations

import unittest

from supplier_triage.evaluator import evaluate_all_checks
from supplier_triage.models import FetchedDocument
from supplier_triage.rubric import load_rubric


def _doc(url: str, text: str, outcome: str = "ok", http_status: int | None = 200, category: str = "Trust & Security", is_pdf: bool = False, pdf_metadata: dict | None = None) -> FetchedDocument:
    return FetchedDocument(
        requested_url=url,
        final_url=url,
        http_status=http_status,
        outcome=outcome,
        category=category,
        extracted_text=text,
        char_count=len(text),
        fetched_at_london="2026-12-28 18:30 GMT",
        is_pdf=is_pdf,
        pdf_metadata=pdf_metadata or {},
    )


class TestEvaluator(unittest.TestCase):
    def setUp(self) -> None:
        self.rubric = load_rubric()

    def test_false_positive_prevention_for_training_and_zdr(self) -> None:
        docs = [
            _doc(
                "https://example.com/privacy",
                (
                    "All staff complete annual employee security training and workforce training on data handling. "
                    "Our cookie policy explains browser cookie retention for 30 days for analytics preferences. "
                    "You may not use inputs to or outputs of the AI Features to train a competing AI model. "
                    "You may not bypass safety controls by means of jailbreaking or prompt injection."
                ),
                category="Privacy & DPA",
            )
        ]
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, docs, ai_applicable=True)}
        # Must NOT false-positive on model training, ZDR, customer data retention, or prompt-injection AUP text
        self.assertEqual(findings["C12"].status, "ASK_VENDOR")
        self.assertEqual(findings["C13"].status, "ASK_VENDOR")
        self.assertEqual(findings["C10"].status, "ASK_VENDOR")
        self.assertEqual(findings["C15"].status, "ASK_VENDOR")
        self.assertEqual(findings["C12"].source_urls, [])
        self.assertEqual(findings["C13"].source_urls, [])
        self.assertEqual(findings["C15"].source_urls, [])

    def test_blocked_and_js_shell_pages_never_produce_evidence(self) -> None:
        docs = [
            _doc(
                "https://trust.example.com/",
                "We hold SOC 2 Type II and ISO 27001 and TLS 1.3 and AES-256.",
                outcome="js_shell",
                http_status=200,
            ),
            _doc(
                "https://example.com/dpa",
                "Data Processing Addendum with 48 hours breach notification SLA.",
                outcome="blocked",
                http_status=403,
            ),
        ]
        findings = evaluate_all_checks(self.rubric, docs, ai_applicable=True)
        for f in findings:
            self.assertEqual(f.status, "ASK_VENDOR")
            self.assertEqual(f.source_urls, [])
            self.assertEqual(f.evidence_snippet, "")

    def test_no_ai_marks_ai_agentic_checks_na(self) -> None:
        docs = [
            _doc(
                "https://example.com/security",
                "We are certified to ISO/IEC 27001, ISO/IEC 27701, ISO 22301, and SOC 2 Type II audited by BSI with annual penetration testing. "
                "Data is encrypted in transit via TLS 1.3 and at rest using AES-256.",
            )
        ]
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, docs, ai_applicable=False)}
        self.assertEqual(findings["C01"].status, "GREEN")
        self.assertIn("ISO/IEC 27001", findings["C01"].detected_items)
        self.assertIn("ISO/IEC 27701", findings["C01"].detected_items)
        self.assertIn("ISO 22301", findings["C01"].detected_items)
        self.assertEqual(findings["C06"].status, "GREEN")
        for cid in ("C12", "C13", "C14", "C15", "C16", "C17", "C18"):
            self.assertEqual(findings[cid].status, "N/A")
            self.assertEqual(findings[cid].source_urls, [])

    def test_rich_public_evidence_and_strict_citation_invariant(self) -> None:
        docs = [
            _doc(
                "https://acme.example/security",
                (
                    "Acme holds SOC 2 Type II, ISO/IEC 27001, ISO/IEC 42001, and undergoes annual third-party penetration testing. "
                    "We enforce SAML 2.0 SSO, MFA, SCIM provisioning, and RBAC across workspaces. "
                    "All customer data is encrypted in transit with TLS 1.3 and at rest with AES-256. "
                    "Our business continuity and disaster recovery plan runs multi-AZ automated backups with a 99.9% uptime SLA. "
                    "We maintain a HackerOne bug bounty programme and coordinated vulnerability disclosure policy. "
                    "Enterprise plans include exportable audit logs streamed to SIEM tools such as Datadog and Splunk. "
                    "Connectors use granular OAuth scopes supporting read-only access separate from write permissions. "
                    "Agent actions enforce indirect prompt injection defences with sandboxed execution and mandatory human-in-the-loop approval gates before executing writes."
                ),
                category="Trust & Security",
            ),
            _doc(
                "https://acme.example/certs/iso27001.pdf",
                "Public PDF document: iso27001.pdf (120,000 bytes, PDF 1.7). PDF Title: ISO 27001 Certificate.",
                category="Certifications & ISO",
                is_pdf=True,
                pdf_metadata={"size_bytes": 120000, "pdf_version": "1.7"},
            ),
            _doc(
                "https://acme.example/dpa",
                (
                    "This Data Processing Addendum covers GDPR and UK GDPR obligations including Standard Contractual Clauses and the UK International Data Transfer Addendum. "
                    "Customer data is hosted in the European Union with EU data residency options. "
                    "Acme will notify customers of a confirmed personal data breach within 48 hours. "
                    "Upon termination, customer data is deleted within 30 days and users have the right to erasure. "
                    "Our list of subprocessors includes AWS and Snowflake, and customers receive 30 days advance notice to subscribe and object to new subprocessors."
                ),
                category="Privacy & DPA",
            ),
            _doc(
                "https://acme.example/ai-privacy",
                (
                    "Business and API customer data is never used to train AI models by default. "
                    "Zero-data-retention (ZDR) is available for enterprise API customers. "
                    "AI features route inference to Anthropic and OpenAI under zero data retention subprocessor terms."
                ),
                category="AI Governance",
            ),
            _doc(
                "https://acme.example/.well-known/security.txt",
                "Contact: mailto:security@acme.example\nPolicy: https://acme.example/security",
                category="Vulnerability & Advisories",
            ),
            _doc(
                "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=acme&resultsPerPage=15",
                "Live NVD CVE API v2.0 lookup for 'acme': 0 raw keyword hits returned; 0 product-matched CVE(s) identified.",
                category="Vulnerability & Advisories",
                pdf_metadata={"matched_cves": [], "total_raw_hits": 0},
            ),
        ]

        findings = evaluate_all_checks(self.rubric, docs, ai_applicable=True)
        usable_urls = {d.final_url for d in docs if d.usable_for_evidence}
        for f in findings:
            self.assertEqual(f.status, "GREEN", f"Expected GREEN for {f.check_id}, got {f.status}: {f.summary}")
            self.assertTrue(len(f.source_urls) >= 1)
            self.assertTrue(bool(f.evidence_snippet.strip()))
            for u in f.source_urls:
                self.assertIn(u, usable_urls)

        c01 = next(f for f in findings if f.check_id == "C01")
        self.assertIn("https://acme.example/certs/iso27001.pdf", c01.source_urls)

    def test_breach_sla_over_72h_is_red(self) -> None:
        docs = [
            _doc(
                "https://slow.example/dpa",
                "We will notify customers of a confirmed personal data breach within 120 hours of discovery.",
                category="Privacy & DPA",
            )
        ]
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, docs)}
        self.assertEqual(findings["C04"].status, "RED")

    def test_live_tls_probe_evidences_transit_only_as_amber_without_faking_at_rest(self) -> None:
        tls_doc = FetchedDocument(
            requested_url="https://lean.example",
            final_url="https://lean.example",
            http_status=200,
            outcome="ok",
            category="Trust & Security",
            extracted_text="Live TLS/HTTPS inspection on https://lean.example: TLSv1.3; HSTS enabled; HTTP redirects to HTTPS.",
            char_count=100,
            fetched_at_london="2026-12-28 19:00 GMT",
            discovery_source="tls_probe",
        )
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, [tls_doc], ai_applicable=True)}
        self.assertEqual(findings["C06"].status, "AMBER")
        self.assertEqual(findings["C06"].source_urls, ["https://lean.example"])
        self.assertIn("encryption at rest was not explicitly stated", findings["C06"].summary)
        # Other unpublished checks must stay strictly ASK_VENDOR
        self.assertEqual(findings["C01"].status, "ASK_VENDOR")
        self.assertEqual(findings["C03"].status, "ASK_VENDOR")

    def test_cloud_host_cert_not_falsely_credited_to_vendor(self) -> None:
        docs = [
            _doc(
                "https://tiny.example/dpa",
                "Infrastructure security: Services are hosted on Amazon Web Services, which maintains SOC 2 Type II and ISO 27001 certifications.",
                category="Privacy & DPA",
            )
        ]
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, docs, ai_applicable=False)}
        self.assertEqual(findings["C01"].status, "ASK_VENDOR")


if __name__ == "__main__":
    unittest.main()
