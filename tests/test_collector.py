"""Unit & mocked-HTTP integration tests for the public evidence collector."""

from __future__ import annotations

import io
import unittest
from unittest.mock import patch
import urllib.error

from supplier_triage.collector import (
    SimpleHTMLTextExtractor,
    classify_document,
    collect_vendor_evidence,
    detect_bot_or_js_shell,
    fetch_url,
    inspect_pdf_bytes,
)
from supplier_triage.models import TriageRequest


class _FakeHTTPResponse:
    def __init__(self, url: str, status: int, content_type: str, body: bytes) -> None:
        self._url = url
        self.status = status
        self.headers = {"Content-Type": content_type, "Content-Encoding": ""}
        self._bio = io.BytesIO(body)

    def geturl(self) -> str:
        return self._url

    def read(self, amt: int = -1) -> bytes:
        return self._bio.read(amt)

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TestCollectorHelpers(unittest.TestCase):
    def test_html_extractor_strips_scripts_and_keeps_links(self) -> None:
        html = """
        <html><head><title>Acme Security</title><script>var x = 'SOC 2 Type II fake';</script></head>
        <body><h1>Security Overview</h1><p>Encrypted with AES-256.</p>
        <a href="/legal/dpa">Data Processing Addendum</a></body></html>
        """
        parser = SimpleHTMLTextExtractor("https://acme.example/security")
        parser.feed(html)
        parser.close()
        self.assertEqual(parser.get_title(), "Acme Security")
        text = parser.get_text()
        self.assertIn("Encrypted with AES-256.", text)
        self.assertNotIn("SOC 2 Type II fake", text)
        self.assertEqual(parser.links, [("https://acme.example/legal/dpa", "Data Processing Addendum")])

    def test_bot_and_js_shell_detection(self) -> None:
        outcome, note = detect_bot_or_js_shell(
            "<html><title>Just a moment...</title><body>Checking your browser before accessing</body></html>",
            "Just a moment...",
            "Checking your browser before accessing",
            2,
        )
        self.assertEqual(outcome, "blocked")
        self.assertIn("Bot protection", note)

        js_outcome, js_note = detect_bot_or_js_shell(
            '<html><div id="root"></div><script src="/app.js"></script><script src="/chunk.js"></script></html>',
            "Trust Centre",
            "Loading...",
            2,
        )
        self.assertEqual(js_outcome, "js_shell")
        self.assertIn("SPA shell", js_note)

    def test_pdf_inspection(self) -> None:
        fake_pdf = b"%PDF-1.7\n1 0 obj\n<< /Title (ISO 27001 Certificate 2026) /Type /Page >>\nendobj\n%%EOF"
        meta, summary = inspect_pdf_bytes(fake_pdf, "https://acme.example/iso27001.pdf")
        self.assertTrue(meta["valid_pdf_header"])
        self.assertEqual(meta["pdf_version"], "1.7")
        self.assertEqual(meta["title"], "ISO 27001 Certificate 2026")
        self.assertIn("iso27001.pdf", summary)

    def test_document_classification(self) -> None:
        self.assertEqual(classify_document("https://acme.example/.well-known/security.txt"), "Vulnerability & Advisories")
        self.assertEqual(classify_document("https://acme.example/legal/subprocessors"), "Subprocessors")
        self.assertEqual(classify_document("https://status.acme.example/"), "Resilience & Status")
        self.assertEqual(classify_document("https://acme.example/legal/dpa"), "Privacy & DPA")
        self.assertEqual(classify_document("https://acme.example/certs/iso-27001.pdf", is_pdf=True), "Certifications & ISO")
        self.assertEqual(classify_document("https://acme.example/enterprise-privacy"), "AI Governance")


class TestCollectorMockHTTP(unittest.TestCase):
    def _mock_urlopen(self, req, timeout=12.0, context=None):
        url = req.full_url
        routes = {
            "https://mockvendor.example": (
                200,
                "text/html; charset=utf-8",
                (
                    "<html><head><title>MockVendor</title></head><body>"
                    "<p>Welcome to MockVendor public SaaS platform for teams worldwide. "
                    "Read our public security overview, data processing terms, and compliance certificates.</p>"
                    "<a href='/security'>Security &amp; Trust</a>"
                    "<a href='/iso-27001.pdf'>ISO 27001 Certificate PDF</a>"
                    "<a href='/blocked'>Protected Portal</a>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "https://mockvendor.example/security": (
                200,
                "text/html; charset=utf-8",
                (
                    "<html><head><title>MockVendor Security</title></head><body>"
                    "<p>MockVendor maintains SOC 2 Type II and ISO/IEC 27001 certification with annual penetration testing. "
                    "All customer data is encrypted in transit with TLS 1.3 and at rest using AES-256. "
                    "SAML SSO, MFA, and RBAC are included for enterprise workspaces.</p>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "https://mockvendor.example/iso-27001.pdf": (
                200,
                "application/pdf",
                b"%PDF-1.7\n<< /Title (MockVendor ISO 27001 Certificate) /Type /Page >>\n%%EOF",
            ),
            "https://mockvendor.example/.well-known/security.txt": (
                200,
                "text/plain",
                b"Contact: mailto:security@mockvendor.example\nExpires: 2027-12-31T00:00:00Z\n",
            ),
            "https://mockvendor.example/soft404/security.txt": (
                200,
                "text/html",
                b"<!DOCTYPE html><html><body>Page not found</body></html>",
            ),
        }
        if url == "https://mockvendor.example/blocked":
            raise urllib.error.HTTPError(url, 403, "Forbidden", hdrs={}, fp=None)
        if url in routes:
            status, ctype, body = routes[url]
            return _FakeHTTPResponse(url, status, ctype, body)
        raise urllib.error.HTTPError(url, 404, "Not Found", hdrs={}, fp=None)

    def test_fetch_pdf_blocked_and_security_txt(self) -> None:
        with patch("urllib.request.urlopen", side_effect=self._mock_urlopen):
            pdf_doc = fetch_url("https://mockvendor.example/iso-27001.pdf", timeout=5)
            self.assertEqual(pdf_doc.outcome, "ok")
            self.assertTrue(pdf_doc.is_pdf)
            self.assertEqual(pdf_doc.category, "Certifications & ISO")

            blk_doc = fetch_url("https://mockvendor.example/blocked", timeout=5)
            self.assertEqual(blk_doc.outcome, "blocked")
            self.assertEqual(blk_doc.http_status, 403)
            self.assertFalse(blk_doc.usable_for_evidence)

            sec_doc = fetch_url("https://mockvendor.example/.well-known/security.txt", timeout=5)
            self.assertEqual(sec_doc.outcome, "ok")
            self.assertIn("security@mockvendor.example", sec_doc.extracted_text)

            soft_404 = fetch_url("https://mockvendor.example/soft404/security.txt", timeout=5)
            self.assertEqual(soft_404.outcome, "http_error")

    def test_collect_discovers_links_and_pdf(self) -> None:
        req = TriageRequest(
            vendor_name="MockVendor",
            vendor_url="https://mockvendor.example",
        )
        with patch("urllib.request.urlopen", side_effect=self._mock_urlopen):
            docs = collect_vendor_evidence(req, max_pages=10, timeout=5, include_nvd=False)
        urls_ok = {d.final_url for d in docs if d.outcome == "ok"}
        self.assertIn("https://mockvendor.example/security", urls_ok)
        self.assertIn("https://mockvendor.example/iso-27001.pdf", urls_ok)
        self.assertIn("https://mockvendor.example/.well-known/security.txt", urls_ok)


if __name__ == "__main__":
    unittest.main()
