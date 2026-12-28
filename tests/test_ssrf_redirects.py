"""Redirect and robots/sitemap SSRF guard coverage."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import unittest
from unittest.mock import patch

from supplier_triage.collector import _fetch_raw_text, fetch_url, ssrf_block_reason


class _RedirectHandler(BaseHTTPRequestHandler):
    hits: list[str] = []

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        type(self).hits.append(self.path)
        if self.path.startswith("/to-metadata"):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        if self.path.startswith("/to-loopback"):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1/secret")
            self.end_headers()
            return
        body = b"User-agent: *\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestRedirectSsrfGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self) -> None:
        _RedirectHandler.hits = []

    def _allow_local_start(self, url: str, *, resolve: bool = True) -> str | None:
        if url.startswith(f"http://127.0.0.1:{self.port}/"):
            return None
        return ssrf_block_reason(url, resolve=resolve)

    def test_fetch_url_blocks_redirect_to_metadata(self) -> None:
        start = f"http://127.0.0.1:{self.port}/to-metadata"
        with patch("supplier_triage.collector.ssrf_block_reason", side_effect=self._allow_local_start):
            doc = fetch_url(start, timeout=3.0)
        self.assertEqual(doc.outcome, "error")
        self.assertIn("SSRF", doc.note)
        self.assertEqual(_RedirectHandler.hits, ["/to-metadata"])

    def test_fetch_url_blocks_redirect_to_loopback(self) -> None:
        start = f"http://127.0.0.1:{self.port}/to-loopback"
        with patch("supplier_triage.collector.ssrf_block_reason", side_effect=self._allow_local_start):
            doc = fetch_url(start, timeout=3.0)
        self.assertEqual(doc.outcome, "error")
        self.assertIn("SSRF", doc.note)
        self.assertEqual(_RedirectHandler.hits, ["/to-loopback"])

    def test_raw_text_refuses_private_and_metadata_urls(self) -> None:
        for url in (
            "http://127.0.0.1/",
            f"http://127.0.0.1:{self.port}/robots.txt",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost/robots.txt",
        ):
            status, text = _fetch_raw_text(url, timeout=2.0)
            self.assertIsNone(status, url)
            self.assertEqual(text, "")
        self.assertEqual(_RedirectHandler.hits, [])

    def test_raw_text_blocks_redirect_to_metadata(self) -> None:
        start = f"http://127.0.0.1:{self.port}/to-metadata"
        with patch("supplier_triage.collector.ssrf_block_reason", side_effect=self._allow_local_start):
            status, text = _fetch_raw_text(start, timeout=3.0)
        self.assertIsNone(status)
        self.assertEqual(text, "")
        self.assertEqual(_RedirectHandler.hits, ["/to-metadata"])


if __name__ == "__main__":
    unittest.main()
