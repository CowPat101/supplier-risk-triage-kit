"""Lightweight stdlib HTTP server & REST API for the Supplier Risk Triage Web UI."""

from __future__ import annotations

from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import urllib.parse
import uuid
from typing import Any

from .engine import run_triage
from .models import TriageResult
from .renderer import build_document_bundle_zip, render_html, render_markdown
from .rubric import load_rubric


WEB_DIR = Path(__file__).resolve().parent / "web"
MAX_CACHED_RUNS = 24


@dataclass
class HttpResponse:
    status: int
    content_type: str
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)


class RunStore:
    """Thread-safe bounded in-memory store for recent live triage runs."""

    def __init__(self, max_items: int = MAX_CACHED_RUNS) -> None:
        self._lock = threading.Lock()
        self._max_items = max_items
        self._runs: dict[str, TriageResult] = {}
        self._order: list[str] = []

    def put(self, result: TriageResult) -> str:
        run_id = uuid.uuid4().hex[:12]
        with self._lock:
            self._runs[run_id] = result
            self._order.append(run_id)
            while len(self._order) > self._max_items:
                evict = self._order.pop(0)
                self._runs.pop(evict, None)
        return run_id

    def get(self, run_id: str) -> TriageResult | None:
        with self._lock:
            return self._runs.get(run_id)


def _list_benchmarks(benchmark_dir: Path | None) -> list[dict[str, Any]]:
    if not benchmark_dir or not benchmark_dir.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for path in sorted(benchmark_dir.glob("*.json")):
        if path.name == "benchmark-summary.json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if "vendor_name" in data and "findings" in data:
                items.append(
                    {
                        "slug": data.get("vendor_slug") or path.stem,
                        "vendor_name": data["vendor_name"],
                        "vendor_url": data.get("vendor_url", ""),
                        "tier_level": data.get("tier", {}).get("level"),
                        "tier_label": data.get("tier", {}).get("label", ""),
                        "status_counts": data.get("status_counts", {}),
                        "generated_at_london": data.get("generated_at_london", ""),
                    }
                )
        except Exception:
            continue
    return items


def _load_benchmark_json(benchmark_dir: Path | None, slug: str) -> dict[str, Any] | None:
    if not benchmark_dir or not benchmark_dir.is_dir():
        return None
    if not slug or "/" in slug or "\\" in slug or ".." in slug:
        return None
    path = benchmark_dir / f"{slug}.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


class TriageWebApp:
    """Framework-free HTTP router for the Supplier Risk Triage Kit Web UI."""

    def __init__(self, benchmark_dir: Path | None = None, triage_fn: Any = None) -> None:
        self.benchmark_dir = benchmark_dir
        self.store = RunStore()
        self.rubric_cache = load_rubric()
        self.index_html_bytes = (WEB_DIR / "index.html").read_bytes()
        self.execute_triage = triage_fn or run_triage

    @staticmethod
    def _json_response(obj: Any, status: int = 200) -> HttpResponse:
        return HttpResponse(
            status=status,
            content_type="application/json; charset=utf-8",
            body=json.dumps(obj, ensure_ascii=False).encode("utf-8"),
        )

    def handle_get(self, raw_path: str) -> HttpResponse:
        path = urllib.parse.urlparse(raw_path).path

        if path in ("/", "/index.html"):
            return HttpResponse(200, "text/html; charset=utf-8", self.index_html_bytes)

        if path == "/api/health":
            return self._json_response(
                {
                    "status": "ok",
                    "rubric_version": self.rubric_cache.get("version"),
                    "checks_count": len(self.rubric_cache.get("checks", [])),
                    "benchmarks_available": len(_list_benchmarks(self.benchmark_dir)),
                }
            )

        if path == "/api/rubric":
            return self._json_response(self.rubric_cache)

        if path == "/api/benchmarks":
            return self._json_response({"benchmarks": _list_benchmarks(self.benchmark_dir)})

        if path.startswith("/api/benchmarks/"):
            parts = path.removeprefix("/api/benchmarks/").split("/")
            slug = urllib.parse.unquote(parts[0])
            if len(parts) == 1:
                data = _load_benchmark_json(self.benchmark_dir, slug)
                if data is None:
                    return self._json_response({"error": "Benchmark brief not found."}, status=404)
                return self._json_response({"run_id": None, "benchmark_slug": slug, "result": data})
            if len(parts) == 2 and parts[1] in ("export.md", "export.html") and self.benchmark_dir:
                ext = "md" if parts[1].endswith(".md") else "html"
                fpath = self.benchmark_dir / f"{slug}.{ext}"
                if not fpath.is_file():
                    return self._json_response({"error": "Export file not found."}, status=404)
                ctype = "text/markdown; charset=utf-8" if ext == "md" else "text/html; charset=utf-8"
                return HttpResponse(
                    200,
                    ctype,
                    fpath.read_bytes(),
                    headers={"Content-Disposition": f'attachment; filename="{slug}-triage-brief.{ext}"'},
                )

        if path.startswith("/api/runs/"):
            parts = path.removeprefix("/api/runs/").split("/")
            if len(parts) == 2:
                run_id, action = parts
                result = self.store.get(run_id)
                if result is None:
                    return self._json_response({"error": "Run not found or expired."}, status=404)
                if action == "export.md":
                    return HttpResponse(
                        200,
                        "text/markdown; charset=utf-8",
                        render_markdown(result).encode("utf-8"),
                        headers={
                            "Content-Disposition": f'attachment; filename="{result.vendor_slug}-triage-brief.md"'
                        },
                    )
                if action == "export.html":
                    return HttpResponse(
                        200,
                        "text/html; charset=utf-8",
                        render_html(result).encode("utf-8"),
                        headers={
                            "Content-Disposition": f'attachment; filename="{result.vendor_slug}-triage-brief.html"'
                        },
                    )
                if action == "bundle.zip":
                    return HttpResponse(
                        200,
                        "application/zip",
                        build_document_bundle_zip(result),
                        headers={
                            "Content-Disposition": f'attachment; filename="{result.vendor_slug}-tprm-evidence-bundle.zip"'
                        },
                    )

        return self._json_response({"error": "Not found."}, status=int(HTTPStatus.NOT_FOUND))

    def handle_post(self, raw_path: str, raw_body: bytes) -> HttpResponse:
        path = urllib.parse.urlparse(raw_path).path
        if path != "/api/triage":
            return self._json_response({"error": "Not found."}, status=int(HTTPStatus.NOT_FOUND))

        if not raw_body or len(raw_body) > 64_000:
            return self._json_response({"error": "Request body empty or too large."}, status=400)

        try:
            body = json.loads(raw_body.decode("utf-8"))
        except json.JSONDecodeError:
            return self._json_response({"error": "Malformed JSON payload."}, status=400)

        vendor = str(body.get("vendor", "")).strip()
        if not vendor:
            return self._json_response({"error": "Field 'vendor' (company name or domain) is required."}, status=400)

        raw_extra = body.get("extra_urls", [])
        if isinstance(raw_extra, str):
            extra_urls = [line.strip() for line in raw_extra.splitlines() if line.strip()]
        elif isinstance(raw_extra, list):
            extra_urls = [str(u).strip() for u in raw_extra if str(u).strip()]
        else:
            extra_urls = []

        safe_extra = [u for u in extra_urls if u.startswith(("http://", "https://"))]

        try:
            result = self.execute_triage(
                vendor,
                vendor_name=str(body.get("vendor_name")).strip() if body.get("vendor_name") else None,
                use_case=str(body.get("use_case") or "General business evaluation").strip(),
                sensitive_data=bool(body.get("sensitive_data", False)),
                autonomous_writes=bool(body.get("autonomous_writes", False)),
                ai_applicable=bool(body.get("ai_applicable", True)),
                extra_urls=safe_extra,
                max_pages=min(int(body.get("max_pages", 18)), 25),
                timeout=min(float(body.get("timeout", 6.0)), 15.0),
                time_budget=min(float(body.get("time_budget", 20.0)), 45.0),
                include_nvd=bool(body.get("include_nvd", True)),
                include_tls=bool(body.get("include_tls", True)),
            )
        except Exception as exc:
            return self._json_response({"error": f"Triage failed: {exc}"}, status=500)

        run_id = self.store.put(result)
        return self._json_response(
            {
                "run_id": run_id,
                "benchmark_slug": None,
                "result": result.to_dict(include_preview=True),
            }
        )


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    benchmark_dir: Path | None = None,
    triage_fn: Any = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer wrapping TriageWebApp."""
    app = TriageWebApp(benchmark_dir=benchmark_dir, triage_fn=triage_fn)

    class TriageRequestHandler(BaseHTTPRequestHandler):
        server_version = "SupplierRiskTriageKit/1.0"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _write_response(self, res: HttpResponse) -> None:
            self.send_response(res.status)
            self.send_header("Content-Type", res.content_type)
            self.send_header("Content-Length", str(len(res.body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in res.headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(res.body)

        def do_GET(self) -> None:  # noqa: N802
            self._write_response(app.handle_get(self.path))

        def do_POST(self) -> None:  # noqa: N802
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._write_response(TriageWebApp._json_response({"error": "Invalid Content-Length."}, status=400))
                return
            raw = self.rfile.read(max(0, min(length, 65_536))) if length > 0 else b""
            self._write_response(app.handle_post(self.path, raw))

    httpd = ThreadingHTTPServer((host, port), TriageRequestHandler)
    httpd.app = app  # type: ignore[attr-defined]
    return httpd


def serve_web_ui(host: str = "127.0.0.1", port: int = 8080, benchmark_dir: Path | None = None) -> None:
    """Run the local TPRM Web UI server until interrupted."""
    httpd = create_server(host=host, port=port, benchmark_dir=benchmark_dir)
    actual_host, actual_port = httpd.server_address[:2]
    print(f"Supplier Risk Triage Kit Web UI listening on http://{actual_host}:{actual_port}", flush=True)
    if benchmark_dir and benchmark_dir.is_dir():
        print(f"Pre-generated benchmark directory: {benchmark_dir}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...", flush=True)
    finally:
        httpd.server_close()
