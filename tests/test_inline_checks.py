"""Checks and exported briefs expose review information without expanders."""

import json
import re
import unittest

from supplier_triage.engine import run_triage
from supplier_triage.models import FetchedDocument
from supplier_triage.server import TriageWebApp


class TestInlineChecks(unittest.TestCase):
    def setUp(self):
        docs = [
            FetchedDocument(
                requested_url="https://sample.example/security",
                final_url="https://sample.example/security",
                http_status=200,
                outcome="ok",
                category="Trust & Security",
                title="Sample Security",
                extracted_text="Data is encrypted in transit via TLS 1.3 and at rest with AES-256.",
                char_count=66,
            )
        ]

        def triage(vendor, **kwargs):
            return run_triage(
                vendor,
                vendor_name="Sample SaaS",
                use_case=kwargs.get("use_case", "Internal wiki"),
                ai_applicable=kwargs.get("ai_applicable", True),
                prefetched_documents=docs,
            )

        self.app = TriageWebApp(triage_fn=triage)

    def _run(self, ai=True):
        response = self.app.handle_post(
            "/api/triage",
            json.dumps({"vendor": "sample.example", "use_case": "Internal wiki", "ai_applicable": ai}).encode(),
        )
        self.assertEqual(response.status, 200)
        return json.loads(response.body)

    def test_every_missing_check_has_a_specific_question(self):
        for ai in (True, False):
            with self.subTest(ai=ai):
                data = self._run(ai)
                findings = data["result"]["findings"]
                missing = {f["check_id"] for f in findings if f["status"] == "ASK_VENDOR"}
                self.assertGreater(len(missing), 5)
                self.assertEqual(set(data["check_questions"]), missing)
                for question in data["check_questions"].values():
                    self.assertIn("Sample SaaS", question)
                    self.assertNotIn("{vendor}", question)
                    self.assertNotIn("{use_case}", question)
                self.assertLessEqual(len(data["result"]["follow_up_questions"]), 5)

    def test_web_ui_and_exports_have_no_collapsible_sections(self):
        data = self._run()
        pages = {
            "web": self.app.handle_get("/").body.decode(),
            "markdown": data["exports"]["markdown"],
            "html": data["exports"]["html"],
        }
        for name, content in pages.items():
            with self.subTest(name=name):
                self.assertIsNone(re.search(r"<details|<summary|aria-expanded", content, re.I))
        for name in ("markdown", "html"):
            for finding in data["result"]["findings"]:
                self.assertIn(finding["check_id"], pages[name])
                for url in finding["source_urls"]:
                    self.assertIn(url, pages[name])


if __name__ == "__main__":
    unittest.main()
