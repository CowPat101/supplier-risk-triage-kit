"""Integration tests for the lightweight TPRM Web UI, REST API router, and HTTP server."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from supplier_triage.engine import run_triage
from supplier_triage.models import FetchedDocument
from supplier_triage.renderer import render_html, render_markdown
from supplier_triage.server import TriageWebApp, create_server


class TestWebServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.bench_dir = Path(self.tmpdir.name)

        self.sample_docs = [
            FetchedDocument(
                requested_url="https://sample.example/security",
                final_url="https://sample.example/security",
                http_status=200,
                outcome="ok",
                category="Trust & Security",
                title="Sample Security",
                extracted_text=(
                    "Sample SaaS maintains SOC 2 Type II, ISO/IEC 27001, SAML SSO, MFA, RBAC, "
                    "TLS 1.3 in transit, and AES-256 at rest."
                ),
                char_count=120,
                note="Fetched cleanly.",
                fetched_at_london="2026-12-28 18:30 GMT",
            )
        ]
        sample_res = run_triage(
            "https://sample.example",
            vendor_name="Sample SaaS",
            use_case="Internal wiki",
            sensitive_data=True,
            prefetched_documents=self.sample_docs,
        )
        (self.bench_dir / "sample-saas.json").write_text(json.dumps(sample_res.to_dict()), encoding="utf-8")
        (self.bench_dir / "sample-saas.md").write_text(render_markdown(sample_res), encoding="utf-8")
        (self.bench_dir / "sample-saas.html").write_text(render_html(sample_res), encoding="utf-8")

        def mock_triage(vendor: str, **kwargs):
            return run_triage(
                vendor,
                use_case=kwargs.get("use_case", "Eval"),
                sensitive_data=kwargs.get("sensitive_data", False),
                autonomous_writes=kwargs.get("autonomous_writes", False),
                ai_applicable=kwargs.get("ai_applicable", True),
                prefetched_documents=self.sample_docs,
            )

        self.app = TriageWebApp(benchmark_dir=self.bench_dir, triage_fn=mock_triage)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_server_binds_and_closes_cleanly(self) -> None:
        httpd = create_server(host="127.0.0.1", port=0, benchmark_dir=self.bench_dir)
        try:
            host, port = httpd.server_address[:2]
            self.assertEqual(host, "127.0.0.1")
            self.assertGreater(port, 0)
        finally:
            httpd.server_close()

    def test_index_health_rubric_and_benchmarks(self) -> None:
        res_index = self.app.handle_get("/")
        self.assertEqual(res_index.status, 200)
        html_body = res_index.body.decode("utf-8")
        self.assertIn("Pulled Public Documentation Library", html_body)
        self.assertIn("Run Triage &amp; Pull Docs", html_body)

        res_health = self.app.handle_get("/api/health")
        self.assertEqual(res_health.status, 200)
        health = json.loads(res_health.body.decode("utf-8"))
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["checks_count"], 18)
        self.assertEqual(health["benchmarks_available"], 1)

        res_rubric = self.app.handle_get("/api/rubric")
        self.assertEqual(res_rubric.status, 200)
        self.assertEqual(len(json.loads(res_rubric.body.decode("utf-8"))["checks"]), 18)

        res_bench = self.app.handle_get("/api/benchmarks/sample-saas")
        self.assertEqual(res_bench.status, 200)
        loaded = json.loads(res_bench.body.decode("utf-8"))
        self.assertEqual(loaded["result"]["vendor_name"], "Sample SaaS")

        res_bench_md = self.app.handle_get("/api/benchmarks/sample-saas/export.md")
        self.assertEqual(res_bench_md.status, 200)
        self.assertIn("# Supplier Risk Triage Brief", res_bench_md.body.decode("utf-8"))

    def test_post_triage_and_exports_and_bundle_zip(self) -> None:
        payload = json.dumps(
            {
                "vendor": "sample.example",
                "use_case": "Knowledge management",
                "sensitive_data": True,
                "autonomous_writes": False,
                "ai_applicable": False,
            }
        ).encode("utf-8")
        res_post = self.app.handle_post("/api/triage", payload)
        self.assertEqual(res_post.status, 200)
        resp = json.loads(res_post.body.decode("utf-8"))

        run_id = resp["run_id"]
        self.assertTrue(run_id)
        self.assertEqual(resp["result"]["tier"]["level"], 2)
        self.assertEqual(resp["result"]["status_counts"]["N/A"], 7)

        res_md = self.app.handle_get(f"/api/runs/{run_id}/export.md")
        self.assertEqual(res_md.status, 200)
        self.assertIn("# Supplier Risk Triage Brief", res_md.body.decode("utf-8"))

        res_html = self.app.handle_get(f"/api/runs/{run_id}/export.html")
        self.assertEqual(res_html.status, 200)
        self.assertIn("<!DOCTYPE html>", res_html.body.decode("utf-8"))

        res_zip = self.app.handle_get(f"/api/runs/{run_id}/bundle.zip")
        self.assertEqual(res_zip.status, 200)
        with zipfile.ZipFile(io.BytesIO(res_zip.body), "r") as zf:
            names = set(zf.namelist())
            self.assertIn("manifest.json", names)
            self.assertTrue(any(n.endswith("-triage-brief.md") for n in names))
            self.assertTrue(any(n.endswith("-triage-brief.html") for n in names))
            self.assertTrue(any(n.startswith("evidence/") for n in names))

    def test_invalid_requests_return_clean_errors(self) -> None:
        self.assertEqual(self.app.handle_post("/api/triage", b"{}").status, 400)
        self.assertEqual(self.app.handle_get("/api/runs/doesnotexist/bundle.zip").status, 404)
        self.assertEqual(self.app.handle_get("/api/benchmarks/../etc/passwd").status, 404)


if __name__ == "__main__":
    unittest.main()
