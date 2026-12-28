"""Unit tests for prioritised follow-up questions, Markdown/HTML rendering, and ZIP bundling."""

from __future__ import annotations

import io
import json
import unittest
import zipfile

from supplier_triage.engine import run_triage
from supplier_triage.models import FetchedDocument
from supplier_triage.renderer import build_document_bundle_zip, render_html, render_markdown


class TestQuestionsAndRenderer(unittest.TestCase):
    def _sample_docs(self) -> list[FetchedDocument]:
        return [
            FetchedDocument(
                requested_url="https://demo.example/security",
                final_url="https://demo.example/security",
                http_status=200,
                outcome="ok",
                category="Trust & Security",
                title="Demo Security",
                extracted_text=(
                    "Demo Corp holds SOC 2 Type II and ISO/IEC 27001 certification with annual penetration testing. "
                    "Data is encrypted in transit via TLS 1.3 and at rest with AES-256."
                ),
                char_count=170,
                note="Fetched cleanly.",
                fetched_at_london="2026-12-28 18:30 GMT",
            ),
            FetchedDocument(
                requested_url="https://trust.demo.example/",
                final_url="https://trust.demo.example/",
                http_status=403,
                outcome="blocked",
                category="Trust & Security",
                note="HTTP 403 (Forbidden); access blocked or rate-limited.",
                fetched_at_london="2026-12-28 18:30 GMT",
            ),
        ]

    def test_tier_1_prioritises_agentic_questions_and_renders_briefs(self) -> None:
        result = run_triage(
            "https://demo.example",
            vendor_name="Demo Corp",
            use_case="Autonomous workflow orchestration",
            sensitive_data=True,
            autonomous_writes=True,
            ai_applicable=True,
            prefetched_documents=self._sample_docs(),
        )
        self.assertEqual(result.tier.level, 1)
        self.assertGreaterEqual(len(result.follow_up_questions), 3)
        self.assertLessEqual(len(result.follow_up_questions), 5)

        # Agentic checks (C12..C17) should rank at the top when autonomous_writes=True and they are ASK_VENDOR
        top_ids = {q.check_id for q in result.follow_up_questions}
        self.assertTrue(top_ids & {"C12", "C13", "C14", "C15", "C16", "C17"})

        md = render_markdown(result)
        self.assertIn("Tier 1 (Deep Review)", md)
        self.assertIn("https://demo.example/security", md)
        self.assertIn("Ask Vendor", md)
        self.assertIn("Pulled Public Documentation & Fetch Log", md)

        html_doc = render_html(result)
        self.assertIn("<!DOCTYPE html>", html_doc)
        self.assertIn("Demo Corp", html_doc)
        self.assertIn("Tier 1 (Deep Review)", html_doc)
        self.assertIn("https://demo.example/security", html_doc)

    def test_no_ai_excludes_ai_questions_and_builds_valid_zip(self) -> None:
        result = run_triage(
            "https://demo.example",
            vendor_name="Demo Corp",
            use_case="Static asset hosting",
            sensitive_data=False,
            autonomous_writes=False,
            ai_applicable=False,
            prefetched_documents=self._sample_docs(),
        )
        self.assertEqual(result.tier.level, 3)
        self.assertEqual(result.status_counts()["N/A"], 7)
        for q in result.follow_up_questions:
            self.assertNotIn(q.check_id, {"C12", "C13", "C14", "C15", "C16", "C17", "C18"})

        zip_bytes = build_document_bundle_zip(result)
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = set(zf.namelist())
            self.assertIn("manifest.json", names)
            self.assertIn("demo-corp-triage-brief.md", names)
            self.assertIn("demo-corp-triage-brief.html", names)
            self.assertTrue(any(n.startswith("evidence/") and n.endswith(".txt") for n in names))
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            self.assertEqual(manifest["vendor_name"], "Demo Corp")


if __name__ == "__main__":
    unittest.main()
