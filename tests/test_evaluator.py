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
        self.assertEqual(findings["C01"].status, "AMBER")  # a claim, not a document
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

    def assert_grade(self, check, expected, text, category="Trust & Security"):
        doc = _doc("https://example.com/evidence", text, category=category)
        grade = next(f for f in evaluate_all_checks(self.rubric, [doc]) if f.check_id == check)
        self.assertEqual(grade.status, expected, text)
        self.assertEqual(grade.source_urls, [] if expected == "ASK_VENDOR" else [doc.final_url])

    def test_completed_assurance_is_distinct_from_a_host_or_planned_audit(self):
        self.assert_grade("C01", "ASK_VENDOR", "Our cloud providers hold ISO 27001 certifications.")
        self.assert_grade("C01", "ASK_VENDOR", "A SOC 2 Type II audit is in progress.")
        self.assert_grade("C01", "AMBER", "Our SOC 2 Type II audit is in progress. We run annual pen tests.")

    def test_regions_and_safeguards_are_separate_requirements(self):
        self.assert_grade("C02", "ASK_VENDOR", "The application is hosted in GCP.")
        self.assert_grade("C02", "AMBER", "Hosted in AWS. We use Standard Contractual Clauses.")
        self.assert_grade("C02", "AMBER", "Data is stored in the UK. International data transfers")
        self.assert_grade("C02", "AMBER", "We do not store customer data in the EU. We use SCCs for international transfers.")
        self.assert_grade("C02", "GREEN", "We store customer data within the UK. We use an IDTA.")
        self.assert_grade("C03", "AMBER", "Our Data Processing Agreement covers GDPR obligations.")
        self.assert_grade("C03", "AMBER", "Our DPA includes the Standard Contractual Clauses.")
        self.assert_grade("C03", "GREEN", "Our GDPR Data Processing Agreement incorporates the UK Addendum.")

    def test_composite_identity_grade_needs_three_current_controls(self):
        self.assert_grade("C05", "AMBER", "Enterprise customers can use SAML SSO and MFA.")
        self.assert_grade("C05", "AMBER", "Enterprise accounts support SAML and SCIM. MFA is coming soon.")
        self.assert_grade("C05", "GREEN", "We provide SAML SSO with 2FA and SCIM.")

    def test_generic_encryption_and_transit_cipher_do_not_prove_storage_cipher(self):
        for text in (
            "Data is encrypted in transit and at rest.",
            "Data is encrypted at rest using AES-256 and in transit with HTTPS.",
            "We use TLS 1.3 with AES-256 in transit. At rest we use encryption.",
            "We use HTTPS in transit.",
            "We use TLS 1.2 in transit. AES-256 at rest is on our roadmap.",
        ):
            self.assert_grade("C06", "AMBER", text)

    def test_citations_cover_both_encryption_requirements(self):
        docs = [_doc(f"https://example.com/security/{i}", "Our service enforces TLS 1.3.") for i in range(4)]
        docs.append(_doc("https://example.com/privacy", "At rest all stored data is encrypted using AES-256."))
        grade = next(f for f in evaluate_all_checks(self.rubric, docs) if f.check_id == "C06")
        self.assertEqual(grade.status, "GREEN")
        self.assertEqual(set(grade.source_urls), {docs[0].final_url, docs[-1].final_url})

    def test_backups_require_availability_evidence_for_green(self):
        self.assert_grade("C07", "AMBER", "Production files are backed up weekly.")
        self.assert_grade("C07", "AMBER", "We run regular backups. Our model accuracy is 99.95%.")
        self.assert_grade("C07", "GREEN", "Automated daily backups are tested. We offer a 99.95% uptime SLA.")

    def test_deletion_deadline_is_distinct_from_rights_and_response_times(self):
        self.assert_grade("C10", "AMBER", "You may request that we erase your personal data.")
        self.assert_grade("C10", "AMBER", "Administrators can configure retention periods.")
        self.assert_grade("C10", "AMBER", "We retain customer data for 12 months.")
        self.assert_grade("C10", "AMBER", "Customers may delete their personal data upon request. You have a right to erasure.")
        self.assert_grade("C10", "ASK_VENDOR", "We acknowledge data deletion requests within 10 days.")
        self.assert_grade("C10", "ASK_VENDOR", "Browser cookies and data are deleted after 30 days.")
        self.assert_grade("C10", "GREEN", "Files in the bin are permanently erased after 14 days.")
        self.assert_grade("C10", "GREEN", "We remove personal data within 2 months of termination.")

    def test_deletion_start_is_not_a_completion_deadline(self):
        self.assert_grade("C10", "AMBER", "We initiate deletion of account data within 14 days.")
        self.assert_grade("C10", "AMBER", "Customer data erasure will begin after 10 days.")
        self.assert_grade("C10", "GREEN", "We start deleting files after 7 days. All files are erased within 45 days.")

    def test_register_table_and_separate_notice_need_local_evidence(self):
        heading = "Subprocessor (company)\n"
        notice = "We give advance notice of material changes."
        self.assert_grade("C11", "ASK_VENDOR", heading + notice, "Subprocessors")
        self.assert_grade("C11", "GREEN", heading + "Amazon Web Services\n" + notice, "Subprocessors")
        self.assert_grade("C11", "AMBER", "We use the following subprocessors: Example Cloud.\n" + notice)
        self.assert_grade("C11", "AMBER", "We give prior notice of changes to our subprocessors.")

    def test_ai_eligibility_and_provider_limitations(self):
        self.assert_grade("C12", "AMBER", "Some customers are opted out of data training automatically.")
        self.assert_grade("C13", "ASK_VENDOR", "What is zero data retention (ZDR)?")
        self.assert_grade("C13", "ASK_VENDOR", "ZDR is not available on this plan.")
        self.assert_grade("C13", "AMBER", "We use zero data retention where technically supported.")
        self.assert_grade("C13", "GREEN", "Enterprise plans offer zero data retention.")
        self.assert_grade("C18", "AMBER", "We rely on third-party AI model providers.")

    def test_register_and_status_quotes_are_extracted_text(self):
        register = _doc("https://example.com/subprocessors", "Subprocessor list\nOpenAI\nModel hosting",
                        category="Subprocessors")
        status = _doc("https://status.example.com", "All systems operational.", category="Resilience & Status")
        findings = {f.check_id: f for f in evaluate_all_checks(self.rubric, [register, status])}
        for check, doc in [("C07", status), ("C18", register)]:
            self.assertEqual(findings[check].source_urls, [doc.final_url])
            self.assertTrue(findings[check].evidence_snippet)
            self.assertIn(findings[check].evidence_snippet, " ".join(doc.extracted_text.split()))

    def test_detection_and_export_need_control_evidence(self):
        self.assert_grade("C15", "GREEN", "This filter detects prompt injection attempts.")
        self.assert_grade("C15", "ASK_VENDOR", "This tool cannot detect prompt injection attempts.")
        self.assert_grade("C17", "AMBER", "Audit logs record important events and changes.")
        self.assert_grade("C17", "AMBER", "Audit logs cannot be exported to your SIEM.")
        self.assert_grade("C17", "GREEN", "Audit logs can be streamed to a SIEM for monitoring.")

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
