"""Bounded headless rendering for public pages that arrive as JavaScript shells.

All browser traffic goes through a loopback forward proxy that resolves each host once,
refuses non-public addresses and connects to the address it checked. That covers
redirects, sub-resources, web sockets and DNS rebinding. DevTools is driven over a private
pipe, so there is no open control port.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import select
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import urllib.request
from urllib.parse import urlsplit

RENDER_CAP = 8.0
_LOCK = threading.Semaphore(2)

# Platforms whose published terms forbid automated collection (reviewed 29 Dec 2026,
# see docs/RENDERING.md). Keys are matched against the detected platform label or host.
NO_RENDER_PLATFORMS = {
    "vanta": ("vanta.com", "https://www.vanta.com/legal/external-user-terms"),
    "drata": ("drata.com", "https://drata.com/trust-center-terms-of-use"),
    "safebase": ("safebase.io", "https://drata.com/trust-center-terms-of-use"),
    "secureframe": ("secureframe.com", "https://secureframe.com/websiteterms"),
    "sprinto": ("sprinto.com", "https://sprinto.com/terms/"),
    "whistic": ("whistic.com", "https://www.whistic.com/terms"),
    "wolfia": ("wolfia.com", "https://wolfia.com/terms"),
}


# Platforms host customers on several domains (for example .io, .us, .eu, .app).
_PLATFORM_TLDS = r"(?:com|io|us|eu|app|net|co|ai|cloud|dev|(?:co|com)\.(?:uk|au)|de|ca)"


def platform_domain(host: str) -> tuple[str, str] | None:
    """(platform, hosting domain) when the host is on any domain variant of a restricted platform."""
    m = re.search(rf"(?:^|\.)(({'|'.join(NO_RENDER_PLATFORMS)})\.{_PLATFORM_TLDS})\.?$", (host or "").lower())
    return (m[2], m[1]) if m else None


def platform_restriction(platform: str, url: str = "") -> tuple[str, str] | None:
    host = (urlsplit(url).hostname or "").lower()
    on = platform_domain(host)
    for name, (domain, terms) in NO_RENDER_PLATFORMS.items():
        if name in (platform or "").lower() or (on and on[0] == name):
            return name, terms
    return None


# Of these, the platforms whose terms restrict automated collection clearly enough that
# the kit does not read their pages with a plain fetch either.
NO_FETCH_PLATFORMS = {"vanta", "drata", "safebase", "wolfia"}
NO_FETCH_REASON = "The platform's terms do not allow automated reading, so this page was not read."
# Platforms whose hosted profiles keep documents behind registration or login.
LOGIN_GATED_PLATFORMS = {"whistic"}
LOGIN_GATED_REASON = "Documents on this platform need registration or login, so this profile was not read. Check it yourself."


def fetch_restriction(platform: str, url: str = "") -> tuple[str, str] | None:
    host = (urlsplit(url).hostname or "").lower()
    on = platform_domain(host)
    for name in sorted(NO_FETCH_PLATFORMS):
        terms = NO_RENDER_PLATFORMS[name][1]
        # The platform's own website is not a hosted trust centre.
        if name in (platform or "").lower() or (on and on[0] == name and host.removeprefix("www.") != on[1]):
            return name, terms
    return None


def login_gated(url: str) -> str:
    """Platform name when the URL is a hosted profile that keeps documents behind login."""
    host = (urlsplit(url).hostname or "").lower()
    on = platform_domain(host)
    if on and on[0] in LOGIN_GATED_PLATFORMS and host.split(".")[0] not in ("www", "help", "support", "docs", "status", "blog", "info", "go") \
            and host != on[1] and urlsplit(url).path.strip("/"):
        return on[0]
    return ""


def hosted_by(name: str, html: str) -> bool:
    """True when the page is built from the platform's own application files, not merely mentioning it."""
    domain = re.escape(name) + r"\." + _PLATFORM_TLDS
    return bool(re.search(rf"""(?i)<(?:script|link)\b[^>]{{0,400}}?(?:src|href)\s*=\s*["']?(?:https?:)?//[a-z0-9.-]+\.{domain}(?:["'/?\s>])""", html[:200_000]))


def find_browser() -> str:
    explicit = os.environ.get("SRTK_CHROME", "")
    if explicit:
        return explicit if os.path.exists(explicit) else ""
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome"):
        path = shutil.which(name)
        if path:
            return path
    mac = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    return mac if os.path.exists(mac) else ""


def public_address(host: str, port: int) -> str:
    """Resolve once and return a vetted address, or raise PermissionError."""
    from .collector import _ip_is_non_public, ssrf_block_reason
    if port not in (80, 443):
        raise PermissionError("port not allowed")
    reason = ssrf_block_reason(f"https://{'[' + host + ']' if ':' in host else host}/", resolve=False)
    if reason:
        raise PermissionError(reason)
    if platform_restriction("", f"https://{host}/"):
        raise PermissionError("platform terms")
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addrs = [i[4][0] for i in infos]
    if not addrs or any(_ip_is_non_public(ipaddress.ip_address(a.split("%")[0])) for a in addrs):
        raise PermissionError("non-public address")
    return addrs[0]


class _Proxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64


class _Tunnel(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(5)
        upstream = None
        try:
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 65536:
                chunk = client.recv(8192)
                if not chunk:
                    return
                head += chunk
            header, _, rest = head.partition(b"\r\n\r\n")
            line = header.split(b"\r\n", 1)[0].decode("latin-1")
            method, target, _ = line.split(" ", 2)
            if method == "CONNECT":
                host, _, port = target.rpartition(":")
                host, port, first = host.strip("[]"), int(port), rest
            else:
                u = urlsplit(target)
                if u.scheme != "http" or not u.hostname:
                    raise PermissionError("scheme")
                host, port = u.hostname, u.port or 80
                path = (u.path or "/") + ("?" + u.query if u.query else "")
                kept = [h for h in header.split(b"\r\n")[1:] if not h.lower().startswith((b"proxy-", b"connection:"))]
                first = b"\r\n".join([f"{method} {path} HTTP/1.1".encode("latin-1"), *kept, b"Connection: close"]) + b"\r\n\r\n" + rest
            upstream = socket.create_connection((self.server.resolve(host, port), port), timeout=4)
            if method == "CONNECT":
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            if first:
                upstream.sendall(first)
            while not self.server.done.is_set():
                ready, _, _ = select.select([client, upstream], [], [], 0.5)
                for s in ready:
                    data = s.recv(65536)
                    if not data:
                        return
                    (upstream if s is client else client).sendall(data)
        except (PermissionError, ValueError):
            self.server.refused += 1
            try:
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
        except OSError:
            pass
        finally:
            if upstream:
                upstream.close()


def start_proxy(resolve=public_address):
    proxy = _Proxy(("127.0.0.1", 0), _Tunnel)
    proxy.resolve, proxy.done, proxy.refused = resolve, threading.Event(), 0
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    return proxy


def stop_proxy(proxy):
    proxy.done.set()
    proxy.shutdown()
    proxy.server_close()


class _Pipe:
    def __init__(self, writer, reader, deadline):
        self.w, self.r, self.deadline, self.buf, self.n = writer, reader, deadline, b"", 0

    def call(self, method, params=None, session=None):
        self.n += 1
        msg = {"id": self.n, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        os.write(self.w, json.dumps(msg).encode() + b"\0")
        while True:
            while b"\0" in self.buf:
                raw, self.buf = self.buf.split(b"\0", 1)
                reply = json.loads(raw)
                if reply.get("id") == self.n:
                    if "error" in reply:
                        raise RuntimeError(reply["error"].get("message", "browser error"))
                    return reply.get("result", {})
            left = self.deadline - time.monotonic()
            if left <= 0 or not select.select([self.r], [], [], left)[0]:
                raise TimeoutError("render time limit")
            chunk = os.read(self.r, 1 << 20)
            if not chunk:
                raise RuntimeError("browser closed")
            self.buf += chunk


def _render_local(url: str, cap: float, resolve=public_address) -> dict:
    exe = find_browser()
    if not exe:
        return {"error": "no browser available"}
    deadline = time.monotonic() + cap
    proxy = start_proxy(resolve)
    profile = tempfile.mkdtemp(prefix="srtk-chrome-")
    to_r, to_w = os.pipe()
    from_r, from_w = os.pipe()

    args = [exe, "--headless=new", "--remote-debugging-pipe", f"--user-data-dir={profile}",
            f"--proxy-server=http://127.0.0.1:{proxy.server_address[1]}", "--proxy-bypass-list=<-loopback>",
            "--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-background-networking", "--disable-sync",
            "--disable-extensions", "--disable-component-update", "--no-first-run", "--no-default-browser-check",
            "--disable-gpu", "--mute-audio", "--blink-settings=imagesEnabled=false", "--disable-dev-shm-usage"]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        args.append("--no-sandbox")
    # Chrome reads DevTools on fd 3 and writes on fd 4.
    proc = None
    html, final = "", url
    try:
        import fcntl
        import sys
        r_hi = fcntl.fcntl(to_r, fcntl.F_DUPFD, 20)
        w_hi = fcntl.fcntl(from_w, fcntl.F_DUPFD, 20)
        prologue = (f"import os,sys;os.dup2({r_hi},3);os.dup2({w_hi},4);os.close({r_hi});os.close({w_hi});"
                    "os.execv(sys.argv[1],sys.argv[1:])")
        proc = subprocess.Popen([sys.executable, "-S", "-c", prologue, *args, "about:blank"], pass_fds=(r_hi, w_hi),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        for fd in (r_hi, w_hi, to_r, from_w):
            os.close(fd)
        to_r = from_w = -1
        pipe = _Pipe(to_w, from_r, deadline)
        target = pipe.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        session = pipe.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]

        def ev(expr):
            res = pipe.call("Runtime.evaluate", {"expression": expr, "returnByValue": True}, session)
            return res.get("result", {}).get("value")
        try:
            pipe.call("Page.enable", session=session)
            nav = pipe.call("Page.navigate", {"url": url}, session)
            if nav.get("errorText"):
                return {"error": f"navigation failed ({nav['errorText']})"}
            last, stable = -1, 0
            while time.monotonic() < deadline - 0.8:
                time.sleep(0.4)
                size = ev("document.readyState!=='loading'&&document.body?document.body.innerText.length:0") or 0
                stable = stable + 1 if size == last and size > 300 else 0
                last = size
                if stable >= 3:
                    break
            got = ev("[document.documentElement.outerHTML.slice(0,3000000),location.href]") or ["", url]
            html, final = got
        except TimeoutError:
            pass
        return {"html": html, "url": final} if html else {"error": "render time limit"}
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        return {"error": f"browser failed ({exc})"[:120]}
    finally:
        if proc:
            try:
                os.killpg(proc.pid, 9)
            except OSError:
                pass
            proc.wait()
        for fd in (to_r, to_w, from_r, from_w):
            if fd >= 0:
                os.close(fd)
        stop_proxy(proxy)
        shutil.rmtree(profile, ignore_errors=True)


def available() -> bool:
    if os.environ.get("SRTK_RENDER", "1") == "0":
        return False
    if os.environ.get("SRTK_RENDER_URL") and os.environ.get("SRTK_RENDER_TOKEN"):
        return True
    return os.name == "posix" and bool(find_browser())


def robots_allows(url: str) -> bool:
    from urllib.robotparser import RobotFileParser
    from .collector import USER_AGENT, _fetch_raw_text
    p = urlsplit(url)
    status, body = _fetch_raw_text(f"{p.scheme}://{p.netloc}/robots.txt", timeout=2.5)
    if status != 200 or "<html" in body[:500].lower():
        return True
    rp = RobotFileParser()
    rp.parse(body.splitlines())
    return rp.can_fetch(USER_AGENT.split("/")[0], url)


def render(url: str, cap: float = RENDER_CAP) -> dict:
    from .collector import ssrf_block_reason
    cap = min(cap, RENDER_CAP)
    reason = ssrf_block_reason(url)
    if reason or platform_restriction("", url):
        return {"error": reason or "platform terms"}
    if not robots_allows(url):
        return {"error": "disallowed by robots.txt"}
    worker, token = os.environ.get("SRTK_RENDER_URL"), os.environ.get("SRTK_RENDER_TOKEN")
    if worker and token:
        req = urllib.request.Request(worker, data=json.dumps({"url": url, "cap": cap}).encode(),
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=cap + 2) as resp:
                return json.loads(resp.read(8_000_000))
        except (OSError, ValueError) as exc:
            return {"error": f"render worker unavailable ({type(exc).__name__})"}
    if not _LOCK.acquire(timeout=1):
        return {"error": "browser busy"}
    try:
        return _render_local(url, cap)
    finally:
        _LOCK.release()


def authorised(header: str, token: str) -> bool:
    return bool(token) and hmac.compare_digest((header or "").encode(), f"Bearer {token}".encode())


def serve_worker(host: str = "127.0.0.1", port: int = 8790) -> None:
    """Authenticated render worker for self-hosting. Requires SRTK_RENDER_TOKEN."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from .collector import ssrf_block_reason
    token = os.environ.get("SRTK_RENDER_TOKEN", "")
    if len(token) < 16:
        raise SystemExit("Set SRTK_RENDER_TOKEN to a secret of at least 16 characters.")

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            if not authorised(self.headers.get("Authorization", ""), token):
                return self._send(401, {"error": "unauthorised"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(min(max(n, 0), 8192)))
                url, cap = str(req["url"]), min(float(req.get("cap", RENDER_CAP)), RENDER_CAP)
            except (ValueError, KeyError, TypeError):
                return self._send(400, {"error": "bad request"})
            reason = ssrf_block_reason(url)
            if reason or platform_restriction("", url):
                return self._send(403, {"error": reason or "platform terms"})
            if not _LOCK.acquire(blocking=False):
                return self._send(429, {"error": "busy"})
            try:
                return self._send(200, _render_local(url, cap))
            finally:
                _LOCK.release()

    ThreadingHTTPServer((host, port), H).serve_forever()
