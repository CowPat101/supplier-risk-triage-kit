"""Tests for the Vercel adapter, stateless exports, and SSRF guard."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from supplier_triage.collector import fetch_url, ssrf_block_reason
from supplier_triage.engine import run_triage
from supplier_triage.models import FetchedDocument
from supplier_triage.server import RunStore, TriageWebApp


def _load_adapter():
    path = Path(__file__).resolve().parents[1] / "api" / "index.py"
    spec = importlib.util.spec_from_file_location("srtk_vercel_index", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestSsrfGuard(unittest.TestCase):
    def test_blocks_private_loopback_link_local_and_schemes(self) -> None:
        blocked = [
            "http://127.0.0.1/",
            "http://localhost/admin",
            "https://[::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.8/secret",
            "http://192.168.1.20/",
            "http://172.16.4.4/",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "gopher://example.com/",
        ]
        for url in blocked:
            self.assertIsNotNone(ssrf_block_reason(url), url)

    def test_allows_public_https_literal_check_without_dns(self) -> None:
        self.assertIsNone(ssrf_block_reason("https://plausible.io/privacy", resolve=False))
        self.assertIsNone(ssrf_block_reason("https://cal.com/", resolve=False))

    def test_fetch_url_does_not_open_blocked_targets(self) -> None:
        with patch("urllib.request.build_opener") as opener:
            doc = fetch_url("http://169.254.169.254/latest/meta-data/")
            opener.assert_not_called()
        self.assertEqual(doc.outcome, "error")
        self.assertIn("SSRF", doc.note)

    def test_api_rejects_loopback_vendor(self) -> None:
        app = TriageWebApp(triage_fn=lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not triage")))
        for vendor in ("http://127.0.0.1/", "http://169.254.169.254/", "file:///etc/passwd", "localhost"):
            res = app.handle_post("/api/triage", json.dumps({"vendor": vendor}).encode())
            self.assertEqual(res.status, 400, vendor)
            body = res.body.decode()
            self.assertTrue("SSRF" in body or "public http(s)" in body, body)


class TestStatelessExports(unittest.TestCase):
    def setUp(self) -> None:
        self.docs = [
            FetchedDocument(
                requested_url="https://sample.example/security",
                final_url="https://sample.example/security",
                http_status=200,
                outcome="ok",
                category="Trust & Security",
                title="Sample Security",
                extracted_text="Sample SaaS maintains SOC 2 Type II and ISO/IEC 27001.",
                char_count=52,
                note="Fetched cleanly.",
                fetched_at_london="2026-12-28 18:30 GMT",
            )
        ]

        def mock_triage(vendor: str, **kwargs):
            return run_triage(
                vendor,
                use_case=kwargs.get("use_case", "Eval"),
                prefetched_documents=self.docs,
            )

        self.app = TriageWebApp(triage_fn=mock_triage)

    def test_triage_response_includes_inline_exports(self) -> None:
        res = self.app.handle_post("/api/triage", json.dumps({"vendor": "sample.example"}).encode())
        self.assertEqual(res.status, 200)
        payload = json.loads(res.body.decode())
        self.assertIn("exports", payload)
        self.assertIn("# Supplier Risk Triage Brief", payload["exports"]["markdown"])
        self.assertIn("<!DOCTYPE html>", payload["exports"]["html"])
        self.assertTrue(payload["exports"].get("bundle_b64"))
        self.assertEqual(len(payload["result"]["findings"]), 18)

    def test_disk_cache_survives_new_store(self) -> None:
        result = run_triage("https://sample.example", prefetched_documents=self.docs)
        store = RunStore()
        run_id = store.put(result)
        fresh = RunStore()
        loaded = fresh.get(run_id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.vendor_slug, result.vendor_slug)


class TestVercelHandlerRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.adapter = _load_adapter()

    def test_resolve_rewritten_paths(self) -> None:
        resolve = self.adapter.resolve_request_path
        self.assertEqual(resolve("/api/index?__srtk_path=/"), "/")
        self.assertEqual(resolve("/api/index?__srtk_path=/api/health"), "/api/health")
        self.assertEqual(resolve("/api/index?__srtk_path=/api/triage"), "/api/triage")
        self.assertEqual(resolve("/api/health"), "/api/health")
        self.assertEqual(resolve("/"), "/")

    def test_wsgi_index_health_and_ssrf(self) -> None:
        app = self.adapter.app

        def call(method: str, path: str, body: bytes = b"", query: str = "") -> tuple[str, bytes]:
            captured: dict[str, str] = {}

            def start_response(status, headers):
                captured["status"] = status

            environ = {
                "REQUEST_METHOD": method,
                "PATH_INFO": path,
                "QUERY_STRING": query,
                "CONTENT_LENGTH": str(len(body)),
                "wsgi.input": io.BytesIO(body),
            }
            chunks = app(environ, start_response)
            return captured["status"], b"".join(chunks)

        status, body = call("GET", "/api/index", query="__srtk_path=/")
        self.assertTrue(status.startswith("200"))
        self.assertIn(b"Pulled Public Documentation Library", body)

        status, body = call("GET", "/api/index", query="__srtk_path=/api/health")
        self.assertTrue(status.startswith("200"))
        health = json.loads(body.decode())
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["checks_count"], 18)

        status, body = call(
            "POST",
            "/api/index",
            body=json.dumps({"vendor": "http://127.0.0.1/"}).encode(),
            query="__srtk_path=/api/triage",
        )
        self.assertTrue(status.startswith("400"))
        self.assertIn(b"SSRF", body)


if __name__ == "__main__":
    unittest.main()
