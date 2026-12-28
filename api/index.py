"""Vercel serverless adapter for the Supplier Risk Triage Kit Web UI.

Vercel loads the BaseHTTPRequestHandler subclass named ``handler``.
The local ``srtk serve`` command is unchanged and does not import this module.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from supplier_triage.server import HttpResponse, TriageWebApp  # noqa: E402


def _benchmark_dir() -> Path | None:
    for candidate in (ROOT / "benchmark" / "output", Path.cwd() / "benchmark" / "output"):
        if candidate.is_dir():
            return candidate
    return None


APP = TriageWebApp(benchmark_dir=_benchmark_dir())


def resolve_request_path(raw_path: str) -> str:
    """Recover the browser path when a Vercel rewrite lands on /api/index."""
    parsed = urllib.parse.urlparse(raw_path or "/")
    query = urllib.parse.parse_qs(parsed.query)
    hinted = query.get("__srtk_path", [""])[0]
    if hinted:
        if not hinted.startswith("/"):
            hinted = "/" + hinted
        return hinted
    path = parsed.path or "/"
    if path in ("/api/index", "/api/index.py", "/api"):
        return "/"
    return path


class handler(BaseHTTPRequestHandler):
    server_version = "SupplierRiskTriageKit/1.0"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _write_response(self, res: HttpResponse) -> None:
        self.send_response(res.status)
        self.send_header("Content-Type", res.content_type)
        self.send_header("Content-Length", str(len(res.body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in res.headers.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(res.body)

    def do_GET(self) -> None:  # noqa: N802
        self._write_response(APP.handle_get(resolve_request_path(self.path)))

    def do_HEAD(self) -> None:  # noqa: N802
        self._write_response(APP.handle_get(resolve_request_path(self.path)))

    def do_POST(self) -> None:  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._write_response(TriageWebApp._json_response({"error": "Invalid Content-Length."}, status=400))
            return
        raw = self.rfile.read(max(0, min(length, 65_536))) if length > 0 else b""
        self._write_response(APP.handle_post(resolve_request_path(self.path), raw))


# Some Vercel Python entrypoints look for a WSGI callable named app.
def app(environ, start_response):  # pragma: no cover - exercised via handler in unit tests
    method = environ.get("REQUEST_METHOD", "GET").upper()
    path = environ.get("PATH_INFO", "/") or "/"
    query = environ.get("QUERY_STRING", "")
    raw_path = path + ("?" + query if query else "")
    resolved = resolve_request_path(raw_path)
    if method == "POST":
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        body = environ["wsgi.input"].read(max(0, min(length, 65_536))) if length > 0 else b""
        res = APP.handle_post(resolved, body)
    else:
        res = APP.handle_get(resolved)
    headers = [
        ("Content-Type", res.content_type),
        ("Content-Length", str(len(res.body))),
        ("Cache-Control", "no-store"),
    ]
    headers.extend(res.headers.items())
    start_response(f"{res.status} {_status_text(res.status)}", headers)
    if method == "HEAD":
        return [b""]
    return [res.body]


def _status_text(status: int) -> str:
    return {
        200: "OK",
        400: "Bad Request",
        404: "Not Found",
        413: "Payload Too Large",
        500: "Internal Server Error",
    }.get(status, "OK")
