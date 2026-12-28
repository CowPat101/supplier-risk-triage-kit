"""Regression tests: C01 must not report a public denial of certification as 'self-claimed'."""

from __future__ import annotations

import re
import unittest

from supplier_triage.engine import run_triage
from supplier_triage.evaluator import classify_claim_polarity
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


def _polarity(sentence: str) -> str:
    m = re.search(r"soc\s*2|iso", sentence, re.IGNORECASE)
    assert m is not None
    return classify_claim_polarity(sentence, m.start(), m.end())


class TestC01NegationRegression(unittest.TestCase):
    PLAUSIBLE = (
        "We don\u2019t hold SOC 2 or ISO 27001 certification yet. "
        "Our SOC 2 Type II audit is in progress. Until then, our completed CAIQ Lite, "
        "the Cloud Security Alliance\u2019s standard security questionnaire, covers our security posture."
    )

    def test_curly_apostrophe_denial_is_negated(self) -> None:
        self.assertEqual(_polarity("We don\u2019t hold SOC 2 or ISO 27001 certification yet."), "negated")
        self.assertEqual(_polarity("We don't hold SOC 2 or ISO 27001 certification yet."), "negated")
        self.assertEqual(_polarity("The vendor doesn\u2019t hold ISO 27001 certification."), "negated")
        self.assertEqual(_polarity("We have no SOC 2 or ISO 27001 certification."), "negated")

    def test_roadmap_wording_is_roadmap(self) -> None:
        self.assertEqual(_polarity("Our SOC 2 Type II audit is in progress."), "roadmap")
        self.assertEqual(_polarity("We are working towards ISO 27001 certification."), "roadmap")

    def test_public_denial_with_audit_in_progress_is_not_self_claimed(self) -> None:
        c01 = _c01(self.PLAUSIBLE)
        self.assertEqual(c01.status, "RED")
        self.assertNotIn("Self-claimed", c01.summary)
        self.assertNotIn("Self-claimed (unverified)", c01.detected_items)
        self.assertIn("publicly states it does not currently hold", c01.summary)
        self.assertEqual(c01.evidence_snippet, "We don\u2019t hold SOC 2 or ISO 27001 certification yet.")
        self.assertIn("https://vendor.example/compliance", c01.source_urls)
        self.assertEqual(c01.provenance, "Stated Policy")

    def test_plain_public_denial_is_red(self) -> None:
        c01 = _c01("We do not currently have SOC 2 Type II certification or ISO 27001 accreditation.")
        self.assertEqual(c01.status, "RED")
        self.assertIn("publicly states it does not hold", c01.summary)

    def test_positive_control_self_claimed_stays_amber(self) -> None:
        c01 = _c01("We are proud to maintain ISO/IEC 27001 and SOC 2 Type II certification for our business.")
        self.assertEqual(c01.status, "AMBER")
        self.assertIn("Self-claimed", c01.summary)
        self.assertEqual(_polarity("We are SOC 2 Type II certified."), "affirmed")

    def test_positive_control_verified_stays_green(self) -> None:
        c01 = _c01(
            "We are certified to ISO/IEC 27001 and SOC 2 Type II audited by BSI, "
            "certificate number IS 123456, valid until 2027."
        )
        self.assertEqual(c01.status, "GREEN")


if __name__ == "__main__":
    unittest.main()
