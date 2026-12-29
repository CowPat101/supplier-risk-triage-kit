"""Unit & mocked-HTTP integration tests for the cold-domain public evidence collector."""

from __future__ import annotations

import io
import time
import unittest
from unittest.mock import MagicMock, patch
import urllib.error
import zlib

from supplier_triage.collector import (
    SimpleHTMLTextExtractor,
    classify_document,
    collect_vendor_evidence,
    detect_bot_or_js_shell,
    detect_platform_fingerprint,
    discover_sitemap_urls,
    fetch_url,
    inspect_pdf_bytes,
    inspect_tls_posture,
    parse_robots_sitemaps,
    parse_sitemap_locs,
)
from supplier_triage.models import TriageRequest


class _FakeHTTPResponse:
    def __init__(self, url: str, status: int, content_type: str, body: bytes, extra_headers: dict | None = None) -> None:
        self._url = url
        self.status = status
        self.headers = {"Content-Type": content_type, "Content-Encoding": ""}
        if extra_headers:
            self.headers.update(extra_headers)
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
    def test_html_extractor_strips_scripts_and_tracks_nav_footer(self) -> None:
        html = """
        <html><head><title>Acme Security</title><script>var x = 'SOC 2 Type II fake';</script></head>
        <body>
          <main><h1>Security Overview</h1><p>Encrypted with AES-256.</p>
          <a href="/features">Features</a></main>
          <footer><a href="/legal/dpa">Data Processing Addendum</a></footer>
        </body></html>
        """
        parser = SimpleHTMLTextExtractor("https://acme.example/security")
        parser.feed(html)
        parser.close()
        self.assertEqual(parser.get_title(), "Acme Security")
        text = parser.get_text()
        self.assertIn("Encrypted with AES-256.", text)
        self.assertNotIn("SOC 2 Type II fake", text)
        self.assertEqual(
            parser.links,
            [
                ("https://acme.example/features", "Features", False),
                ("https://acme.example/legal/dpa", "Data Processing Addendum", True),
            ],
        )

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

    def test_platform_fingerprinting_trust_centres_and_status(self) -> None:
        self.assertEqual(
            detect_platform_fingerprint("https://trust.vanta.com/acme")[0],
            "Vanta Trust Centre",
        )
        self.assertEqual(
            detect_platform_fingerprint(
                "https://trust.smallco.example/",
                '<html><script src="https://cdn.drata.com/trust.js"></script></html>',
            )[0],
            "Drata Trust Centre",
        )
        self.assertEqual(
            detect_platform_fingerprint(
                "https://security.smallco.example/",
                "<html><body>Powered by SafeBase</body></html>",
            )[0],
            "SafeBase Trust Centre",
        )
        self.assertEqual(
            detect_platform_fingerprint("https://smallco.instatus.com/")[0],
            "Instatus",
        )
        self.assertEqual(
            detect_platform_fingerprint("https://status.smallco.example/", "<html>Powered by Better Stack</html>")[0],
            "BetterStack Status",
        )

    def test_pdf_inspection_with_flatedecode_stream(self) -> None:
        stream_content = b"BT /F1 12 Tf (Acme Corp holds ISO/IEC 27001 certification valid through 2027.) Tj ET"
        compressed = zlib.compress(stream_content)
        fake_pdf = (
            b"%PDF-1.7\n1 0 obj\n<< /Title (ISO 27001 Certificate 2026) /Type /Page >>\nendobj\n"
            b"2 0 obj\n<< /Filter /FlateDecode >>\nstream\n"
            + compressed
            + b"\nendstream\nendobj\n%%EOF"
        )
        meta, summary = inspect_pdf_bytes(fake_pdf, "https://acme.example/iso27001.pdf")
        self.assertTrue(meta["valid_pdf_header"])
        self.assertEqual(meta["pdf_version"], "1.7")
        self.assertEqual(meta["title"], "ISO 27001 Certificate 2026")
        self.assertIn("ISO/IEC 27001 certification", summary)

    def test_robots_and_sitemap_parsing(self) -> None:
        robots = """
        User-agent: *
        Disallow: /admin
        Sitemap: https://smallco.example/sitemap_index.xml
        """
        self.assertEqual(parse_robots_sitemaps(robots), ["https://smallco.example/sitemap_index.xml"])

        idx_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <sitemap><loc>https://smallco.example/sitemap-legal.xml</loc></sitemap>
        </sitemapindex>"""
        children, pages = parse_sitemap_locs(idx_xml)
        self.assertEqual(children, ["https://smallco.example/sitemap-legal.xml"])
        self.assertEqual(pages, [])

        urlset_xml = """<?xml version="1.0" encoding="UTF-8"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>https://smallco.example/security</loc></url>
          <url><loc>https://smallco.example/blog/new-logo</loc></url>
        </urlset>"""
        children2, pages2 = parse_sitemap_locs(urlset_xml)
        self.assertEqual(children2, [])
        self.assertEqual(len(pages2), 2)

    def test_document_classification(self) -> None:
        self.assertEqual(classify_document("https://acme.example/.well-known/security.txt"), "Vulnerability & Advisories")
        self.assertEqual(classify_document("https://acme.example/legal/subprocessors"), "Subprocessors")
        self.assertEqual(classify_document("https://status.acme.example/"), "Resilience & Status")
        self.assertEqual(classify_document("https://acme.example/legal/dpa"), "Privacy & DPA")
        self.assertEqual(classify_document("https://acme.example/certs/iso-27001.pdf", is_pdf=True), "Certifications & ISO")
        self.assertEqual(classify_document("https://acme.example/enterprise-privacy"), "AI Governance")


class TestCollectorMockHTTP(unittest.TestCase):
    def _mock_urlopen(self, req, timeout=6.0, context=None):
        url = req.full_url
        routes = {
            "https://mockvendor.example": (
                200,
                "text/html; charset=utf-8",
                (
                    "<html><head><title>MockVendor</title></head><body>"
                    "<p>Welcome to MockVendor public SaaS platform for teams worldwide. "
                    "Read our public security overview, data processing terms, and compliance certificates.</p>"
                    "<footer>"
                    "<a href='/security'>Security &amp; Trust</a>"
                    "<a href='https://mockvendor.notion.site/dpa-subprocessors'>DPA &amp; Subprocessors</a>"
                    "<a href='https://trust.vanta.com/mockvendor'>Trust Centre</a>"
                    "<a href='/iso-27001.pdf'>ISO 27001 Certificate PDF</a>"
                    "<a href='/blocked'>Protected Portal</a>"
                    "</footer></body></html>"
                ).encode("utf-8"),
            ),
            "https://mockvendor.example/robots.txt": (
                200,
                "text/plain",
                b"User-agent: *\nSitemap: https://mockvendor.example/sitemap.xml\n",
            ),
            "https://mockvendor.example/sitemap.xml": (
                200,
                "application/xml",
                (
                    "<?xml version='1.0' encoding='UTF-8'?>"
                    "<urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>"
                    "<url><loc>https://mockvendor.example/legal/privacy</loc></url>"
                    "<url><loc>https://mockvendor.example/blog/funding-news</loc></url>"
                    "</urlset>"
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
            "https://mockvendor.example/legal/privacy": (
                200,
                "text/html; charset=utf-8",
                (
                    "<html><head><title>Privacy Policy</title></head><body>"
                    "<p>MockVendor complies with GDPR and UK GDPR and offers a Data Processing Addendum with SCCs. "
                    "Upon account deletion, customer data is erased within 30 days.</p>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "https://mockvendor.notion.site/dpa-subprocessors": (
                200,
                "text/html; charset=utf-8",
                (
                    "<html><head><title>MockVendor Subprocessors</title></head><body>"
                    "<p>Our current list of subprocessors includes AWS and Stripe. "
                    "Customers receive 30 days advance notice and can subscribe to subprocessor updates to object.</p>"
                    "</body></html>"
                ).encode("utf-8"),
            ),
            "https://trust.vanta.com/mockvendor": (
                200,
                "text/html; charset=utf-8",
                b'<html><head><title>MockVendor Trust</title></head><body><div id="root"></div><script src="/vanta.js"></script><script src="/app.js"></script></body></html>',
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

    def test_cold_domain_discovers_sitemap_external_docs_vanta_and_pdf(self) -> None:
        req = TriageRequest(
            vendor_name="MockVendor",
            vendor_url="https://mockvendor.example",
        )
        with patch("urllib.request.urlopen", side_effect=self._mock_urlopen):
            docs, _ = collect_vendor_evidence(
                req,
                max_pages=15,
                timeout=5,
                time_budget=10.0,
                include_nvd=False,
                include_tls=False,
            )
        urls_ok = {d.final_url for d in docs if d.outcome == "ok"}
        self.assertIn("https://mockvendor.example/security", urls_ok)
        self.assertIn("https://mockvendor.example/legal/privacy", urls_ok)  # from sitemap.xml!
        self.assertIn("https://mockvendor.notion.site/dpa-subprocessors", urls_ok)  # external Notion doc!
        self.assertIn("https://mockvendor.example/iso-27001.pdf", urls_ok)
        self.assertIn("https://mockvendor.example/.well-known/security.txt", urls_ok)
        # Blog URL from sitemap must be filtered out
        self.assertNotIn("https://mockvendor.example/blog/funding-news", urls_ok)

        # Vanta trust centre recognised from its address, without being fetched.
        vanta_docs = [d for d in docs if d.platform_tag == "Vanta Trust Centre"]
        self.assertEqual(len(vanta_docs), 1)
        self.assertEqual(vanta_docs[0].outcome, "blocked")
        self.assertTrue(vanta_docs[0].terms_url)
        self.assertEqual(vanta_docs[0].final_url, "https://trust.vanta.com/mockvendor")

    def test_sitemap_discovery_helper(self) -> None:
        with patch("urllib.request.urlopen", side_effect=self._mock_urlopen):
            hits = discover_sitemap_urls("https://mockvendor.example", "mockvendor.example", timeout=3)
        urls = [u for _, u in hits]
        self.assertIn("https://mockvendor.example/legal/privacy", urls)
        self.assertNotIn("https://mockvendor.example/blog/funding-news", urls)

    def test_tls_posture_inspection_mocked(self) -> None:
        fake_tls_sock = MagicMock()
        fake_tls_sock.version.return_value = "TLSv1.3"
        fake_tls_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        fake_tls_sock.getpeercert.return_value = {
            "issuer": ((("organizationName", "Let's Encrypt"),), (("commonName", "E6"),)),
            "notAfter": "Jun 01 12:00:00 2027 GMT",
        }
        fake_tls_sock.__enter__.return_value = fake_tls_sock
        fake_raw_sock = MagicMock()
        fake_raw_sock.__enter__.return_value = fake_raw_sock

        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.return_value = fake_tls_sock

        def _fake_urlopen(req, timeout=5.0, context=None):
            return _FakeHTTPResponse(
                "https://smallco.example",
                200,
                "text/html",
                b"ok",
                extra_headers={"Strict-Transport-Security": "max-age=31536000; includeSubDomains"},
            )

        fake_opener = MagicMock()
        fake_opener.open.side_effect = urllib.error.HTTPError(
            "http://smallco.example/",
            301,
            "Moved Permanently",
            hdrs={"Location": "https://smallco.example/"},
            fp=None,
        )

        with (
            patch("socket.create_connection", return_value=fake_raw_sock),
            patch("ssl.create_default_context", return_value=fake_ctx),
            patch("urllib.request.urlopen", side_effect=_fake_urlopen),
            patch("urllib.request.build_opener", return_value=fake_opener),
        ):
            posture, tls_doc = inspect_tls_posture("https://smallco.example", timeout=3.0)

        self.assertEqual(posture["tls_version"], "TLSv1.3")
        self.assertTrue(posture["hsts_present"])
        self.assertTrue(posture["http_to_https_redirect"])
        self.assertIn("Let's Encrypt", posture["cert_issuer"])
        self.assertIsNotNone(tls_doc)
        self.assertEqual(tls_doc.discovery_source, "tls_probe")
        self.assertIn("TLSv1.3", tls_doc.extracted_text)

    def test_time_budget_bounds_execution(self) -> None:
        def _slow_urlopen(req, timeout=6.0, context=None):
            time.sleep(0.15)
            return self._mock_urlopen(req, timeout=timeout, context=context)

        req = TriageRequest(vendor_name="MockVendor", vendor_url="https://mockvendor.example")
        t0 = time.monotonic()
        with patch("urllib.request.urlopen", side_effect=_slow_urlopen):
            docs, _ = collect_vendor_evidence(
                req,
                max_pages=12,
                timeout=2.0,
                time_budget=3.0,
                include_nvd=False,
                include_tls=False,
            )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0)
        self.assertGreaterEqual(len(docs), 1)


if __name__ == "__main__":
    unittest.main()
