"""Redirect and robots/sitemap SSRF guard coverage without requiring loopback TCP."""

from __future__ import annotations

import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from supplier_triage.collector import (
    _PublicOnlyRedirectHandler,
    _fetch_raw_text,
    fetch_url,
)


class _FakeResponse:
    def __init__(self, url: str, body: bytes = b"ok") -> None:
        self.status = 200
        self.headers = {"Content-Type": "text/plain"}
        self._url = url
        self._body = body

    def geturl(self) -> str:
        return self._url

    def read(self, _n: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _RedirectingOpener:
    def __init__(self, handlers: tuple[object, ...], target: str, followed: list[str]) -> None:
        self.handlers = handlers
        self.target = target
        self.followed = followed

    def open(self, req: urllib.request.Request, timeout: float | None = None) -> _FakeResponse:
        guard = next((h for h in self.handlers if isinstance(h, _PublicOnlyRedirectHandler)), None)
        if guard is None:
            self.followed.append(self.target)
            return _FakeResponse(self.target)
        guard.redirect_request(req, None, 302, "Found", {}, self.target)
        self.followed.append(self.target)
        return _FakeResponse(self.target)


class TestRedirectSsrfGuard(unittest.TestCase):
    def test_redirect_handler_blocks_metadata_and_loopback(self) -> None:
        handler = _PublicOnlyRedirectHandler()
        req = urllib.request.Request("https://example.com/")
        for target in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1/",
        ):
            with self.assertRaises(urllib.error.URLError) as ctx:
                handler.redirect_request(req, None, 302, "Found", {}, target)
            self.assertIn("SSRF", str(ctx.exception))

    def _assert_fetch_blocks(self, target: str) -> None:
        followed: list[str] = []

        def fake_build_opener(*handlers: object) -> _RedirectingOpener:
            return _RedirectingOpener(handlers, target, followed)

        with patch("urllib.request.build_opener", side_effect=fake_build_opener):
            doc = fetch_url("https://example.com/start", timeout=3.0)
        self.assertEqual(doc.outcome, "error")
        self.assertIn("SSRF", doc.note)
        self.assertEqual(followed, [])

    def test_fetch_url_blocks_redirect_to_metadata(self) -> None:
        self._assert_fetch_blocks("http://169.254.169.254/latest/meta-data/")

    def test_fetch_url_blocks_redirect_to_loopback(self) -> None:
        self._assert_fetch_blocks("http://127.0.0.1/")

    def test_raw_text_refuses_private_and_metadata_urls(self) -> None:
        with patch("supplier_triage.collector._open_public_url", side_effect=AssertionError("must not open")):
            for url in (
                "http://127.0.0.1/",
                "http://169.254.169.254/latest/meta-data/",
                "http://localhost/robots.txt",
            ):
                status, text = _fetch_raw_text(url, timeout=2.0)
                self.assertIsNone(status, url)
                self.assertEqual(text, "")

    def test_raw_text_blocks_redirect_to_metadata(self) -> None:
        followed: list[str] = []
        target = "http://169.254.169.254/latest/meta-data/"

        def fake_build_opener(*handlers: object) -> _RedirectingOpener:
            return _RedirectingOpener(handlers, target, followed)

        with patch("urllib.request.build_opener", side_effect=fake_build_opener):
            status, text = _fetch_raw_text("https://example.com/robots.txt", timeout=3.0)
        self.assertIsNone(status)
        self.assertEqual(text, "")
        self.assertEqual(followed, [])


if __name__ == "__main__":
    unittest.main()
