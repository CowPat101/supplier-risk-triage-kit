"""C01 only credits certifications the supplier claims for itself."""

from __future__ import annotations

import unittest

from supplier_triage.engine import run_triage
from supplier_triage.models import FetchedDocument


def _doc(url: str, text: str) -> FetchedDocument:
    return FetchedDocument(
        requested_url=url,
        final_url=url,
        http_status=200,
        outcome="ok",
        category="Trust & Security",
        content_type="text/html",
        title="Compliance",
        extracted_text=text,
        char_count=len(text),
        fetched_at_london="2026-12-28 22:30 GMT",
        is_pdf=False,
        platform_tag="",
        discovery_source="nav/footer",
        discovered_links=[],
    )


def _c01(text: str):
    result = run_triage(
        "https://vendor.example",
        vendor_name="Vendor",
        prefetched_documents=[_doc("https://vendor.example/compliance", text)],
    )
    return next(f for f in result.findings if f.check_id == "C01")

class TestC01Attribution(unittest.TestCase):
    def assert_not_credited(self, text):
        finding = _c01(text)
        self.assertEqual(finding.status, "ASK_VENDOR", finding.summary)

    def test_third_party_certificates_are_not_credited(self):
        for text in (
            "Northwind reviews the supplier due diligence and obtains the third party\u2019s assurance reports "
            "where available (e.g. ISO 27001, ISO 27701 or SOC 2 Type II report). Certificate number AB12345.",
            "Our sub-processors maintain recognised security standards, including SOC 2 Type II and ISO 27001.",
            "Customer records are hosted on Examplecloud, which maintains ISO 27001 certification.",
            "Each of our cloud service providers holds a SOC 2 Type II report.",
            "We select ISO 27001 certified data centres for all workloads.",
            "Every year we review audit reports from our vendors' estates: our key vendors provide ISO 27001 certificates.",
        ):
            with self.subTest(text=text):
                self.assert_not_credited(text)

    def test_unanswered_question_is_not_a_claim(self):
        self.assert_not_credited("What does SOC 2 Type II compliance mean?\nIt is a framework used across the industry.")

    def test_negative_answer_is_a_denial(self):
        for answer in ("No.", "Not yet. We hope to pursue it later.", "We aren't certified at the moment."):
            with self.subTest(answer=answer):
                finding = _c01(f"Are you ISO 27001 or SOC 2 certified?\n{answer}")
                self.assertEqual(finding.status, "RED", finding.summary)
                self.assertIn("Publicly stated: not certified", finding.detected_items)

    def test_positive_answer_is_a_claim(self):
        finding = _c01("Is Northwind SOC 2 Type II compliant?\nYes.")
        self.assertEqual(finding.status, "AMBER")
        self.assertIn("SOC 2 Type II", finding.detected_items)

    def test_genuine_claims_survive(self):
        for text in (
            "Northwind is SOC 2 Type II audited and our cloud providers operate in the EU.",
            "We engage independent third-party auditors to complete our SOC 2 Type II audit every year.",
            "Customers can request our SOC 2 Type II report under NDA.",
            "We are ISO 27001 certified, and our hosting providers are too.",
        ):
            with self.subTest(text=text):
                self.assertEqual(_c01(text).status, "AMBER", text)

    def test_helping_customers_comply_is_not_a_claim(self):
        self.assert_not_credited("Northwind helps your team achieve SOC 2 Type II compliance faster.")

    def test_alignment_is_not_certification(self):
        self.assert_not_credited("Our business continuity framework is based on ISO 22301 principles.")

    def test_testing_restriction_is_not_penetration_testing(self):
        self.assert_not_credited("You must obtain prior written permission before conducting penetration tests on our service.")


if __name__ == "__main__":
    unittest.main()
