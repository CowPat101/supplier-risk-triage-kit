"""Polite, fast, zero-hardcoding public-evidence collector for SaaS & AI suppliers."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import gzip
from html.parser import HTMLParser
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from zoneinfo import ZoneInfo
import zlib
from typing import Any

from .models import FetchedDocument, TriageRequest

LONDON_TZ = ZoneInfo("Europe/London")

USER_AGENT = (
    "SupplierRiskTriageKit/1.1 (+https://github.com/CowPat101/supplier-risk-triage-kit; "
    "public-pages-only)"
)

BLOCK_TAGS = {
    "p", "div", "section", "article", "header", "footer", "main", "aside",
    "h1", "h2", "h3", "h4", "h5", "h6", "li", "ul", "ol", "tr", "td", "th",
    "br", "hr", "blockquote", "pre", "dd", "dt", "figcaption",
}

SKIP_TAGS = {"script", "style", "noscript", "svg", "template", "iframe", "canvas"}

BOT_BLOCK_MARKERS = (
    "just a moment...",
    "attention required! | cloudflare",
    "cf-browser-verification",
    "checking your browser before accessing",
    "verify you are human",
    "enable javascript and cookies to continue",
    "px-captcha",
    "access to this page has been denied",
    "datadome",
    "incapsula incident id",
    "ray id:",
    "cloudflare ray id",
)

JS_SHELL_MARKERS = (
    "you need to enable javascript to run this app",
    "please enable javascript to view this site",
    "javascript is required to view this page",
    "this site requires javascript",
    "enable javascript to run",
)

DISCOVERY_KEYWORDS = (
    "security", "trust", "privacy", "dpa", "data-processing", "subprocessor",
    "sub-processor", "compliance", "iso", "soc2", "soc-2", "gdpr", "legal",
    "terms", "status", "bcp", "resilience", "availability", "sla", "cookie",
    "data-policy", "data-protection", "vulnerability", "bug-bounty", "bounty",
    "advisories", "advisory", "enterprise-privacy", "ai-security", "ai-privacy",
    "data-usage", "whitepaper", "certificate", "cert", "security-measures",
    "docs", "help", "ai", "imprint", "audit",
)

SITEMAP_HIGH_VALUE_KEYWORDS = (
    "security", "trust", "privacy", "dpa", "data-processing", "data-policy",
    "data-protection", "subprocessor", "sub-processor", "compliance", "iso",
    "soc2", "soc-2", "gdpr", "legal", "terms", "status", "bcp", "resilience",
    "availability", "sla", "vulnerability", "bounty", "advisory", "cookie",
    "ai-privacy", "ai-security", "data-usage", "enterprise", "docs/security",
    "help/security", "help/privacy",
)

TRUST_HOST_PREFIXES = (
    "trust.", "security.", "privacy.", "status.", "legal.",
    "docs.", "help.", "support.", "platform.", "compliance.",
)

SUBDOMAIN_PROBES = (
    "trust",
    "security",
    "status",
    "legal",
    "docs",
    "help",
)

# External doc, trust-centre, status, and PDF storage hosts commonly used by small vendors
EXTERNAL_DOC_HOSTS = (
    # Trust centres & compliance portals
    "vanta.com",
    "drata.com",
    "safebase.io",
    "secureframe.com",
    "sprinto.com",
    "whistic.com",
    "conveyor.com",
    "onetrust.com",
    # Status pages
    "statuspage.io",
    "instatus.com",
    "betterstack.com",
    "betteruptime.com",
    "cachethq.io",
    # Small-vendor external documentation & help centres
    "notion.site",
    "notion.so",
    "gitbook.io",
    "helpscoutdocs.com",
    "intercom.help",
    "zendesk.com",
    "readme.io",
    "github.com",
    "docs.github.com",
    "hackerone.com",
    "bugcrowd.com",
    # Parent/affiliated or public PDF/CDN hosts
    "atlassian.com",
    "claude.com",
    "salesforce.com",
    "ctfassets.net",
    "amazonaws.com",
    "storage.googleapis.com",
    "drive.google.com",
    "docs.google.com",
    "blob.core.windows.net",
    "r2.dev",
)

# Fingerprints for third-party trust-centre & status platforms: (Label, host_patterns, html_patterns, category)
PLATFORM_FINGERPRINTS: tuple[tuple[str, tuple[str, ...], tuple[str, ...], str], ...] = (
    (
        "Vanta Trust Centre",
        ("vanta.com", "trust.vanta.com", "app.vanta.com"),
        ("vantatrust", "vanta-trust", "powered by vanta", "static.vanta.com", "cdn.vanta.com"),
        "Trust & Security",
    ),
    (
        "Drata Trust Centre",
        ("drata.com", "app.drata.com", "trust.drata.com"),
        ("powered by drata", "drata-trust", "drata trust center", "drata trust centre", "cdn.drata.com"),
        "Trust & Security",
    ),
    (
        "SafeBase Trust Centre",
        ("safebase.io", "app.safebase.io"),
        ("powered by safebase", "safebase-trust", "cdn.safebase.io", "app.safebase.io/assets"),
        "Trust & Security",
    ),
    (
        "Secureframe Trust Centre",
        ("secureframe.com",),
        ("powered by secureframe", "cdn.secureframe.com", "trust.secureframe.com/assets"),
        "Trust & Security",
    ),
    (
        "Sprinto Trust Centre",
        ("sprinto.com",),
        ("powered by sprinto", "cdn.sprinto.com"),
        "Trust & Security",
    ),
    (
        "Whistic Trust Centre",
        ("whistic.com",),
        ("powered by whistic", "cdn.whistic.com"),
        "Trust & Security",
    ),
    (
        "Conveyor Trust Centre",
        ("conveyor.com", "app.conveyor.com"),
        ("powered by conveyor", "cdn.conveyor.com"),
        "Trust & Security",
    ),
    (
        "OneTrust Privacy Portal",
        ("onetrust.com",),
        ("powered by onetrust", "privacyportal.onetrust.com"),
        "Privacy & DPA",
    ),
    (
        "Statuspage.io",
        ("statuspage.io",),
        ("atlassian statuspage", "statuspage-cdn", "dka575ofm4ao0.cloudfront.net"),
        "Resilience & Status",
    ),
    (
        "Instatus",
        ("instatus.com",),
        ("powered by instatus", "cdn.instatus.com"),
        "Resilience & Status",
    ),
    (
        "BetterStack Status",
        ("betterstack.com", "betteruptime.com"),
        ("powered by better stack", "powered by better uptime", "betterstackdata.com", "betterstack.com/status-page", "uptime.betterstack.com"),
        "Resilience & Status",
    ),
    (
        "Cachet Status",
        ("cachethq.io",),
        ("powered by cachet", "cachethq"),
        "Resilience & Status",
    ),
)

COMMON_PUBLIC_PATHS = (
    "/security",
    "/trust",
    "/privacy",
    "/legal/privacy",
    "/legal/privacy-policy",
    "/dpa",
    "/legal/dpa",
    "/data-policy",
    "/subprocessors",
    "/legal/subprocessors",
    "/compliance",
    "/terms",
)

MAX_PDF_BYTES = 5 * 1024 * 1024  # 5 MiB cap per PDF for Raspberry Pi safety
MAX_HTML_BYTES = 2 * 1024 * 1024  # 2 MiB cap per HTML page


def now_london_str() -> str:
    return datetime.now(LONDON_TZ).strftime("%Y-%m-%d %H:%M %Z")


def slugify(text: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return cleaned or "vendor"


def normalise_vendor_input(vendor_input: str) -> tuple[str, str]:
    """Return (display_name, homepage_url) from a vendor name, domain, or URL."""
    raw = vendor_input.strip()
    if re.match(r"^https?://", raw, re.IGNORECASE):
        parsed = urllib.parse.urlparse(raw)
        host = parsed.netloc.lower()
        base_name = host.removeprefix("www.").split(".")[0].capitalize()
        url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or ''}".rstrip("/")
        return base_name, url
    if "." in raw and " " not in raw:
        host = raw.lower().strip("/")
        base_name = host.removeprefix("www.").split(".")[0].capitalize()
        return base_name, f"https://{host}"
    slug = slugify(raw)
    return raw, f"https://{slug}.com"


def is_ip_or_localhost(host: str) -> bool:
    clean = host.lower().split(":")[0].strip("[]")
    if clean in ("localhost", "127.0.0.1", "::1"):
        return True
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", clean))


def registrable_domain(url: str) -> str:
    host = urllib.parse.urlparse(url).netloc.lower().split(":")[0]
    if is_ip_or_localhost(host):
        return host
    host = host.removeprefix("www.")
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "org", "gov", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def detect_platform_fingerprint(url: str, html_raw: str = "", title: str = "") -> tuple[str, str | None]:
    """Identify third-party hosted trust-centre or status platforms.

    Returns (platform_tag, preferred_category_or_None).
    """
    low_url = url.lower()
    host = urllib.parse.urlparse(low_url).netloc.split(":")[0]
    sample_html = f"{title.lower()}\n{html_raw[:45_000].lower()}"

    for label, host_pats, html_pats, pref_cat in PLATFORM_FINGERPRINTS:
        if any(host == hp or host.endswith("." + hp) for hp in host_pats):
            return label, pref_cat
        if html_raw and any(pat in sample_html for pat in html_pats):
            return label, pref_cat
    return "", None


def is_allowed_discovery_host(candidate_url: str, primary_domain: str) -> tuple[bool, bool]:
    """Return (allowed, is_external_host)."""
    parsed = urllib.parse.urlparse(candidate_url)
    if parsed.scheme not in {"http", "https"}:
        return False, False
    host = parsed.netloc.lower().split(":")[0]
    if not host:
        return False, False
    if host == primary_domain or host.endswith("." + primary_domain):
        return True, False
    if any(host == h or host.endswith("." + h) for h in EXTERNAL_DOC_HOSTS):
        return True, True
    return False, True


class SimpleHTMLTextExtractor(HTMLParser):
    """Lightweight stdlib HTML-to-text & nav/footer-aware link extractor."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_depth = 0
        self._nav_footer_depth = 0
        self._in_title = False
        self._in_a = False
        self._current_href = ""
        self._current_in_nav_footer = False
        self._current_link_text: list[str] = []
        self.title_parts: list[str] = []
        self.meta_description = ""
        self.text_parts: list[str] = []
        self.links: list[tuple[str, str, bool]] = []  # (url, anchor_text, in_nav_or_footer)
        self.script_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag == "script":
            self.script_count += 1
        if tag in SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return

        if tag in ("nav", "footer", "header"):
            self._nav_footer_depth += 1

        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            if attr_map.get("name", "").lower() == "description" and attr_map.get("content"):
                self.meta_description = attr_map["content"].strip()
        elif tag == "a" and attr_map.get("href"):
            href = attr_map["href"].strip()
            if not href.startswith(("#", "javascript:", "mailto:", "tel:")):
                resolved = urllib.parse.urljoin(self.base_url, href)
                resolved = urllib.parse.urldefrag(resolved).url
                self._in_a = True
                self._current_href = resolved
                self._current_in_nav_footer = self._nav_footer_depth > 0
                self._current_link_text = []

        if tag in BLOCK_TAGS:
            self.text_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth > 0:
            return

        if tag in ("nav", "footer", "header"):
            self._nav_footer_depth = max(0, self._nav_footer_depth - 1)

        if tag == "title":
            self._in_title = False
        elif tag == "a" and self._in_a:
            label = " ".join("".join(self._current_link_text).split())
            self.links.append((self._current_href, label, self._current_in_nav_footer))
            self._in_a = False
            self._current_href = ""
            self._current_in_nav_footer = False
            self._current_link_text = []

        if tag in BLOCK_TAGS:
            self.text_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._in_a:
            self._current_link_text.append(data)
        self.text_parts.append(data)

    def get_title(self) -> str:
        return " ".join("".join(self.title_parts).split()).strip()

    def get_text(self) -> str:
        raw = "".join(self.text_parts)
        lines = [" ".join(line.split()) for line in raw.splitlines()]
        non_empty = [line for line in lines if line]
        return "\n".join(non_empty)


def classify_document(
    url: str,
    title: str = "",
    text: str = "",
    is_pdf: bool = False,
    platform_category: str | None = None,
) -> str:
    """Classify a public URL/document into one of the 7 TPRM categories."""
    low_url = url.lower()
    low_title = title.lower()
    combined = f"{low_url} {low_title}"

    if "services.nvd.nist.gov" in low_url or "/.well-known/security.txt" in low_url:
        return "Vulnerability & Advisories"
    if any(k in combined for k in ("bug-bounty", "bugbounty", "hackerone", "bugcrowd", "vulnerability", "advisories", "advisory", "cve", "security.txt", "security.md")):
        return "Vulnerability & Advisories"
    if any(k in combined for k in ("subprocessor", "sub-processor")):
        return "Subprocessors"
    if any(k in combined for k in ("status.", "/status", "statuspage", "instatus", "betterstack", "betteruptime", "uptime", "bcp", "disaster-recovery", "business-continuity", "availability")):
        return "Resilience & Status"
    if any(k in combined for k in ("iso-27001", "iso27001", "iso-27701", "iso-22301", "iso-42001", "soc2", "soc-2", "certificate", "compliance", "attestation")) or (is_pdf and any(k in combined for k in ("iso", "soc", "cert", "audit"))):
        return "Certifications & ISO"
    if platform_category:
        return platform_category
    if any(k in combined for k in ("enterprise-privacy", "ai-security", "ai-privacy", "notion-ai", "claude", "data-usage", "model-training", "zero-data-retention", "/ai")):
        return "AI Governance"
    if any(k in combined for k in ("privacy", "dpa", "data-processing", "data-policy", "data-protection", "gdpr", "terms", "legal", "imprint")):
        return "Privacy & DPA"
    if any(k in combined for k in ("trust", "security", "whitepaper")):
        return "Trust & Security"

    sample = text[:2000].lower()
    if "data processing addendum" in sample or "privacy policy" in sample:
        return "Privacy & DPA"
    if "subprocessor" in sample or "sub-processor" in sample:
        return "Subprocessors"
    return "Trust & Security"


def _extract_pdf_text_streams(data: bytes, max_chars: int = 8000) -> str:
    """Best-effort stdlib PDF text extractor for uncompressed & FlateDecode streams."""
    extracted_chunks: list[str] = []
    total = 0

    def _pull_text_ops(stream_bytes: bytes) -> None:
        nonlocal total
        if total >= max_chars:
            return
        text_latin = stream_bytes.decode("latin-1", errors="ignore")
        # Extract literal strings from PDF Tj / TJ operators: (Hello world) Tj
        for m in re.finditer(r"\(([^()\\]{2,180}(?:\\.[^()\\]{0,180})*)\)", text_latin):
            raw_s = m.group(1)
            unesc = re.sub(r"\\([()\\])", r"\1", raw_s)
            unesc = unesc.replace("\\n", " ").replace("\\r", " ").replace("\\t", " ")
            printable = "".join(ch for ch in unesc if 32 <= ord(ch) <= 126)
            printable = " ".join(printable.split())
            # Keep only chunks that look like real readable text (at least 40% letters/spaces)
            if len(printable) >= 3:
                alpha_ratio = sum(c.isalpha() or c.isspace() for c in printable) / len(printable)
                if alpha_ratio >= 0.55:
                    extracted_chunks.append(printable)
                    total += len(printable) + 1
                    if total >= max_chars:
                        return

    # Inspect stream ... endstream blocks (capped at first 35 streams)
    for idx, match in enumerate(re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL)):
        if idx >= 35 or total >= max_chars:
            break
        raw_stream = match.group(1)
        if len(raw_stream) > 400_000:
            continue
        # Try FlateDecode first; fall back to raw stream if already uncompressed
        try:
            decompressed = zlib.decompress(raw_stream)
            _pull_text_ops(decompressed)
        except zlib.error:
            _pull_text_ops(raw_stream)

    joined = " ".join(extracted_chunks)
    return " ".join(joined.split())[:max_chars]


def inspect_pdf_bytes(data: bytes, url: str) -> tuple[dict[str, Any], str]:
    """Validate %PDF- magic bytes and extract lightweight metadata + readable text streams."""
    is_valid_pdf = data.startswith(b"%PDF-")
    version = ""
    if is_valid_pdf:
        first_line = data[:20].decode("latin-1", errors="ignore")
        m = re.match(r"%PDF-([0-9.]+)", first_line)
        if m:
            version = m.group(1)

    latin = data[:250_000].decode("latin-1", errors="ignore")
    meta: dict[str, Any] = {
        "valid_pdf_header": is_valid_pdf,
        "pdf_version": version or "unknown",
        "size_bytes": len(data),
    }
    for field_name in ("Title", "Author", "Subject", "Producer", "Creator"):
        match = re.search(rf"/{field_name}\s*\(([^()<>]{{1,180}})\)", latin)
        if match:
            val = re.sub(r"\\([()\\])", r"\1", match.group(1)).strip()
            if val:
                meta[field_name.lower()] = val
    page_markers = len(re.findall(r"/Type\s*/Page\b", data.decode("latin-1", errors="ignore")))
    if page_markers > 0:
        meta["estimated_pages"] = page_markers

    filename = urllib.parse.urlparse(url).path.rsplit("/", 1)[-1] or "document.pdf"
    parts = [f"Public PDF document: {filename} ({len(data):,} bytes, PDF {meta['pdf_version']})."]
    if meta.get("title"):
        parts.append(f"PDF Title: {meta['title']}.")
    if meta.get("subject"):
        parts.append(f"PDF Subject: {meta['subject']}.")

    if is_valid_pdf:
        stream_text = _extract_pdf_text_streams(data)
        if len(stream_text) >= 40:
            meta["extracted_text_chars"] = len(stream_text)
            parts.append(stream_text)

    return meta, "\n".join(parts)


def detect_bot_or_js_shell(html_raw: str, title: str, text: str, script_count: int) -> tuple[str, str]:
    """Return (outcome, note) distinguishing real content vs bot block vs JS-only SPA shell."""
    low_html = html_raw[:30_000].lower()
    low_title = title.lower()
    low_text = text.lower()

    for marker in BOT_BLOCK_MARKERS:
        if marker in low_title or marker in low_text or (marker in low_html and len(text) < 1200):
            return "blocked", f"Bot protection or access challenge detected ('{marker}')."

    for marker in JS_SHELL_MARKERS:
        if marker in low_text or (marker in low_html and len(text) < 500):
            return "js_shell", f"JavaScript-only portal shell detected ('{marker}')."

    if len(text) < 220 and (script_count >= 2 or "__next_data__" in low_html or 'id="root"' in low_html or 'id="app"' in low_html):
        return "js_shell", f"JS-rendered SPA shell ({len(text)} extracted chars, {script_count} scripts); requires headless browser."

    if len(text) < 80:
        return "js_shell", f"Minimal visible text extracted ({len(text)} chars); likely dynamic or empty shell."

    return "ok", ""


def _decode_body(raw: bytes, content_encoding: str, content_type: str) -> str:
    enc = content_encoding.lower()
    data = raw
    if "gzip" in enc:
        try:
            data = gzip.decompress(raw)
        except OSError:
            data = raw
    elif "deflate" in enc:
        try:
            data = zlib.decompress(raw)
        except zlib.error:
            data = raw

    charset = "utf-8"
    m = re.search(r"charset=([a-zA-Z0-9._-]+)", content_type, re.IGNORECASE)
    if m:
        charset = m.group(1)
    try:
        return data.decode(charset, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def fetch_url(
    url: str,
    timeout: float = 6.0,
    ssl_context: ssl.SSLContext | None = None,
    discovery_source: str = "",
) -> FetchedDocument:
    """Fetch a single public URL politely and classify its outcome honestly."""
    fetched_at = now_london_str()
    ctx = ssl_context or ssl.create_default_context()
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/pdf,application/json,text/plain;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-GB,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = getattr(resp, "status", 200)
            final_url = resp.geturl()
            content_type = resp.headers.get("Content-Type", "")
            content_encoding = resp.headers.get("Content-Encoding", "")

            is_pdf = "application/pdf" in content_type.lower() or final_url.lower().split("?")[0].endswith(".pdf")
            max_bytes = MAX_PDF_BYTES if is_pdf else MAX_HTML_BYTES
            raw_bytes = resp.read(max_bytes)

            if is_pdf:
                pdf_meta, summary_text = inspect_pdf_bytes(raw_bytes, final_url)
                if not pdf_meta.get("valid_pdf_header"):
                    return FetchedDocument(
                        requested_url=url,
                        final_url=final_url,
                        http_status=status,
                        outcome="error",
                        category=classify_document(final_url, is_pdf=True),
                        content_type=content_type,
                        note="Expected PDF but response did not have a valid %PDF header.",
                        fetched_at_london=fetched_at,
                        is_pdf=False,
                        discovery_source=discovery_source,
                    )
                title = str(pdf_meta.get("title") or urllib.parse.urlparse(final_url).path.rsplit("/", 1)[-1])
                extra_txt = (
                    f", {pdf_meta['extracted_text_chars']:,} text chars extracted"
                    if pdf_meta.get("extracted_text_chars")
                    else ""
                )
                return FetchedDocument(
                    requested_url=url,
                    final_url=final_url,
                    http_status=status,
                    outcome="ok",
                    category=classify_document(final_url, title=title, text=summary_text, is_pdf=True),
                    content_type=content_type,
                    title=title,
                    extracted_text=summary_text,
                    char_count=len(summary_text),
                    note=f"Public PDF fetched ({len(raw_bytes):,} bytes{extra_txt}).",
                    fetched_at_london=fetched_at,
                    is_pdf=True,
                    pdf_metadata=pdf_meta,
                    discovery_source=discovery_source,
                    raw_bytes=raw_bytes,
                )

            body_text = _decode_body(raw_bytes, content_encoding, content_type)

            # Plain text (e.g. /.well-known/security.txt)
            if "text/plain" in content_type.lower() or final_url.lower().endswith("security.txt"):
                stripped = body_text.strip()
                if stripped.lower().startswith("<!doctype html") or "<html" in stripped[:300].lower():
                    return FetchedDocument(
                        requested_url=url,
                        final_url=final_url,
                        http_status=status,
                        outcome="http_error",
                        category="Vulnerability & Advisories",
                        content_type=content_type,
                        note="Soft 404: security.txt returned an HTML page instead of RFC 9116 plain text.",
                        fetched_at_london=fetched_at,
                        discovery_source=discovery_source,
                    )
                if "contact:" not in stripped.lower() and final_url.lower().endswith("security.txt"):
                    return FetchedDocument(
                        requested_url=url,
                        final_url=final_url,
                        http_status=status,
                        outcome="http_error",
                        category="Vulnerability & Advisories",
                        content_type=content_type,
                        note="security.txt missing required RFC 9116 'Contact:' field.",
                        fetched_at_london=fetched_at,
                        discovery_source=discovery_source,
                    )
                return FetchedDocument(
                    requested_url=url,
                    final_url=final_url,
                    http_status=status,
                    outcome="ok",
                    category=classify_document(final_url, title="security.txt", text=stripped),
                    content_type=content_type,
                    title="security.txt" if final_url.lower().endswith("security.txt") else final_url,
                    extracted_text=stripped,
                    char_count=len(stripped),
                    note="Plain-text public disclosure fetched.",
                    fetched_at_london=fetched_at,
                    discovery_source=discovery_source,
                    raw_bytes=raw_bytes,
                )

            # JSON
            if "application/json" in content_type.lower():
                return FetchedDocument(
                    requested_url=url,
                    final_url=final_url,
                    http_status=status,
                    outcome="ok",
                    category=classify_document(final_url, text=body_text),
                    content_type=content_type,
                    title=final_url,
                    extracted_text=body_text,
                    char_count=len(body_text),
                    note="Public JSON endpoint fetched.",
                    fetched_at_london=fetched_at,
                    discovery_source=discovery_source,
                    raw_bytes=raw_bytes,
                )

            # HTML
            parser = SimpleHTMLTextExtractor(final_url)
            parser.feed(body_text)
            parser.close()
            title = parser.get_title()
            text = parser.get_text()
            if parser.meta_description and parser.meta_description not in text:
                text = f"{parser.meta_description}\n{text}" if text else parser.meta_description

            platform_tag, plat_cat = detect_platform_fingerprint(final_url, body_text, title)
            outcome, note = detect_bot_or_js_shell(body_text, title, text, parser.script_count)
            category = classify_document(final_url, title=title, text=text, platform_category=plat_cat)

            if platform_tag:
                if outcome == "ok":
                    note = f"{platform_tag} detected and fetched cleanly."
                else:
                    note = f"{platform_tag} detected — {note} Request SOC 2 / ISO pack directly via this portal."
            elif outcome == "ok":
                note = "Fetched cleanly."

            return FetchedDocument(
                requested_url=url,
                final_url=final_url,
                http_status=status,
                outcome=outcome,
                category=category,
                content_type=content_type,
                title=title,
                extracted_text=text if outcome == "ok" else "",
                char_count=len(text) if outcome == "ok" else 0,
                note=note,
                fetched_at_london=fetched_at,
                platform_tag=platform_tag,
                discovery_source=discovery_source,
                discovered_links=parser.links if outcome == "ok" else [],
            )

    except urllib.error.HTTPError as exc:
        code = exc.code
        final_url = exc.geturl() or url
        platform_tag, plat_cat = detect_platform_fingerprint(final_url)
        outcome = "blocked" if code in (401, 403, 429) else "http_error"
        note = (
            f"HTTP {code} ({exc.reason}); access blocked or rate-limited."
            if outcome == "blocked"
            else f"HTTP {code} ({exc.reason})."
        )
        if platform_tag:
            note = f"{platform_tag} detected — {note}"
        return FetchedDocument(
            requested_url=url,
            final_url=final_url,
            http_status=code,
            outcome=outcome,
            category=classify_document(final_url, platform_category=plat_cat),
            note=note,
            fetched_at_london=fetched_at,
            platform_tag=platform_tag,
            discovery_source=discovery_source,
        )
    except (TimeoutError, socket.timeout):
        return FetchedDocument(
            requested_url=url,
            final_url=url,
            http_status=None,
            outcome="timeout",
            category=classify_document(url),
            note=f"Request timed out after {timeout:.0f}s.",
            fetched_at_london=fetched_at,
            discovery_source=discovery_source,
        )
    except urllib.error.URLError as exc:
        reason = str(exc.reason)
        is_timeout = "timed out" in reason.lower()
        return FetchedDocument(
            requested_url=url,
            final_url=url,
            http_status=None,
            outcome="timeout" if is_timeout else "error",
            category=classify_document(url),
            note=f"Network error: {reason[:160]}",
            fetched_at_london=fetched_at,
            discovery_source=discovery_source,
        )
    except Exception as exc:  # pragma: no cover - defensive fallback
        return FetchedDocument(
            requested_url=url,
            final_url=url,
            http_status=None,
            outcome="error",
            category=classify_document(url),
            note=f"Fetch error: {type(exc).__name__}: {str(exc)[:140]}",
            fetched_at_london=fetched_at,
            discovery_source=discovery_source,
        )


def _fetch_raw_text(url: str, timeout: float = 5.0, ssl_context: ssl.SSLContext | None = None) -> tuple[int | None, str]:
    """Lightweight helper for robots.txt and sitemap.xml discovery."""
    ctx = ssl_context or ssl.create_default_context()
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/plain,application/xml,text/xml,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = getattr(resp, "status", 200)
            raw = resp.read(1_000_000)
            text = _decode_body(raw, resp.headers.get("Content-Encoding", ""), resp.headers.get("Content-Type", ""))
            return status, text
    except Exception:
        return None, ""


def parse_robots_sitemaps(robots_text: str) -> list[str]:
    """Extract Sitemap: URLs from a robots.txt body."""
    sitemaps: list[str] = []
    for line in robots_text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.lower().startswith("sitemap:"):
            sm_url = line.split(":", 1)[1].strip()
            if sm_url.startswith(("http://", "https://")) and sm_url not in sitemaps:
                sitemaps.append(sm_url)
    return sitemaps


def parse_sitemap_locs(xml_text: str) -> tuple[list[str], list[str]]:
    """Parse sitemap XML returning (child_sitemap_urls, page_urls)."""
    child_sitemaps: list[str] = []
    page_urls: list[str] = []
    clean = xml_text.strip()
    if not clean:
        return child_sitemaps, page_urls
    try:
        root = ET.fromstring(clean)
        root_tag = root.tag.lower().rsplit("}", 1)[-1]
        if root_tag == "sitemapindex":
            for elem in root.iter():
                if elem.tag.lower().rsplit("}", 1)[-1] == "loc" and elem.text:
                    u = elem.text.strip()
                    if u.startswith(("http://", "https://")):
                        child_sitemaps.append(u)
        else:
            for elem in root.iter():
                if elem.tag.lower().rsplit("}", 1)[-1] == "loc" and elem.text:
                    u = elem.text.strip()
                    if u.startswith(("http://", "https://")):
                        page_urls.append(u)
        return child_sitemaps, page_urls
    except ET.ParseError:
        # Resilient fallback for mildly malformed XML
        locs = re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", clean, re.IGNORECASE)
        if "<sitemapindex" in clean.lower():
            return locs, []
        return [], locs


def discover_sitemap_urls(
    primary_url: str,
    primary_domain: str,
    timeout: float = 5.0,
    ssl_context: ssl.SSLContext | None = None,
    max_results: int = 12,
) -> list[tuple[int, str]]:
    """Fetch robots.txt & sitemap.xml (bounded) and return scored TPRM/legal candidate URLs."""
    parsed = urllib.parse.urlparse(primary_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    _, robots_text = _fetch_raw_text(f"{origin}/robots.txt", timeout=timeout, ssl_context=ssl_context)
    sitemap_urls = parse_robots_sitemaps(robots_text)
    if not sitemap_urls:
        sitemap_urls = [f"{origin}/sitemap.xml", f"{origin}/sitemap_index.xml"]

    discovered_pages: list[str] = []
    fetched_sitemaps: set[str] = set()
    queue = list(sitemap_urls[:3])

    while queue and len(fetched_sitemaps) < 4:
        sm_url = queue.pop(0)
        if sm_url in fetched_sitemaps:
            continue
        fetched_sitemaps.add(sm_url)
        status, xml_text = _fetch_raw_text(sm_url, timeout=timeout, ssl_context=ssl_context)
        if status != 200 or not xml_text:
            continue
        child_sms, pages = parse_sitemap_locs(xml_text)
        discovered_pages.extend(pages)
        if child_sms:
            # Prioritise child sitemaps that look relevant (pages/docs/legal/security)
            child_sms.sort(
                key=lambda u: sum(1 for k in ("legal", "security", "doc", "help", "page", "main") if k in u.lower()),
                reverse=True,
            )
            for csm in child_sms[:2]:
                if csm not in fetched_sitemaps:
                    queue.append(csm)

    scored: list[tuple[int, str]] = []
    seen: set[str] = set()
    for u in discovered_pages:
        if u in seen:
            continue
        seen.add(u)
        low = u.lower()
        if any(skip in low for skip in ("/blog/", "/changelog/", "/tag/", "/author/", "/careers", "/jobs")):
            continue
        # Only score URLs on vendor domain or explicit TPRM keyword matches
        allowed, _ = is_allowed_discovery_host(u, primary_domain)
        if not allowed:
            continue
        score = 0
        for kw in SITEMAP_HIGH_VALUE_KEYWORDS:
            if kw in low:
                score += 5
        if low.split("?")[0].endswith(".pdf") and score > 0:
            score += 6
        if score >= 5:
            # Prefer shallower paths (e.g. /security over /docs/v1/old/security/foo)
            depth = urllib.parse.urlparse(u).path.strip("/").count("/")
            scored.append((max(1, score - depth), u))

    scored.sort(key=lambda pair: pair[0], reverse=True)
    return scored[:max_results]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def inspect_tls_posture(vendor_url: str, timeout: float = 5.0) -> tuple[dict[str, Any], FetchedDocument | None]:
    """Perform live public TLS/HTTPS & security-header inspection on the vendor's primary domain."""
    parsed = urllib.parse.urlparse(vendor_url)
    host = parsed.netloc.split(":")[0].lower()
    fetched_at = now_london_str()
    https_url = f"https://{host}"

    if not host or is_ip_or_localhost(host):
        return {}, None

    posture: dict[str, Any] = {
        "host": host,
        "url": https_url,
        "tls_version": None,
        "cipher": None,
        "cert_issuer": None,
        "cert_not_after": None,
        "cert_days_remaining": None,
        "http_to_https_redirect": None,
        "hsts_present": False,
        "hsts_header": None,
        "checked_at_london": fetched_at,
        "error": None,
    }

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                posture["tls_version"] = tls_sock.version()
                cipher_info = tls_sock.cipher()
                if cipher_info:
                    posture["cipher"] = cipher_info[0]
                cert = tls_sock.getpeercert() or {}
                issuer_parts = []
                for rdn in cert.get("issuer", ()):
                    for k, v in rdn:
                        if k in ("organizationName", "commonName"):
                            issuer_parts.append(str(v))
                if issuer_parts:
                    posture["cert_issuer"] = " / ".join(dict.fromkeys(issuer_parts))
                not_after = cert.get("notAfter")
                if not_after:
                    posture["cert_not_after"] = not_after
                    try:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_rem = (exp_dt - datetime.now(timezone.utc)).days
                        posture["cert_days_remaining"] = days_rem
                    except ValueError:
                        pass
    except Exception as exc:
        posture["error"] = f"TLS handshake failed: {type(exc).__name__}: {str(exc)[:120]}"
        return posture, None

    # Check HSTS header on HTTPS
    try:
        req_https = urllib.request.Request(https_url, method="HEAD", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req_https, timeout=timeout, context=ctx) as resp:
            hsts = resp.headers.get("Strict-Transport-Security")
            if hsts:
                posture["hsts_present"] = True
                posture["hsts_header"] = hsts.strip()
    except Exception:
        # Some origins reject HEAD; try lightweight GET read(1)
        try:
            req_get = urllib.request.Request(https_url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req_get, timeout=timeout, context=ctx) as resp:
                hsts = resp.headers.get("Strict-Transport-Security")
                if hsts:
                    posture["hsts_present"] = True
                    posture["hsts_header"] = hsts.strip()
        except Exception:
            pass

    # Check HTTP -> HTTPS redirect (without following redirects)
    try:
        opener = urllib.request.build_opener(_NoRedirectHandler())
        req_http = urllib.request.Request(f"http://{host}/", headers={"User-Agent": USER_AGENT})
        try:
            with opener.open(req_http, timeout=min(timeout, 4.0)) as resp:
                posture["http_to_https_redirect"] = resp.geturl().lower().startswith("https://")
        except urllib.error.HTTPError as err:
            if err.code in (301, 302, 303, 307, 308):
                loc = err.headers.get("Location", "")
                posture["http_to_https_redirect"] = loc.lower().startswith("https://")
            else:
                posture["http_to_https_redirect"] = False
    except Exception:
        posture["http_to_https_redirect"] = None

    # Build verifiable technical summary snippet
    parts = [f"Live TLS/HTTPS inspection on {https_url}: {posture['tls_version']}"]
    if posture["cipher"]:
        parts.append(f"({posture['cipher']})")
    if posture["cert_issuer"]:
        exp_str = f", valid until {posture['cert_not_after']}" if posture["cert_not_after"] else ""
        parts.append(f"certificate issued by {posture['cert_issuer']}{exp_str}")
    if posture["hsts_present"]:
        parts.append(f"HSTS enabled ({posture['hsts_header']})")
    else:
        parts.append("HSTS header not observed")
    if posture["http_to_https_redirect"] is True:
        parts.append("HTTP redirects to HTTPS")
    elif posture["http_to_https_redirect"] is False:
        parts.append("HTTP-to-HTTPS redirect not observed")

    summary_text = "; ".join(parts) + "."
    tls_doc = FetchedDocument(
        requested_url=https_url,
        final_url=https_url,
        http_status=200,
        outcome="ok",
        category="Trust & Security",
        content_type="text/plain",
        title=f"Live TLS / HTTPS Posture ({host})",
        extracted_text=summary_text,
        char_count=len(summary_text),
        note=f"Live TLS probe: {posture['tls_version']}, HSTS={'Yes' if posture['hsts_present'] else 'No'}.",
        fetched_at_london=fetched_at,
        discovery_source="tls_probe",
        pdf_metadata={"tls_posture": posture},
    )
    return posture, tls_doc


def _score_discovered_link(url: str, anchor: str, primary_domain: str, in_nav_footer: bool = False) -> int:
    allowed, is_external = is_allowed_discovery_host(url, primary_domain)
    if not allowed:
        return 0
    low_url = url.lower()
    low_anchor = anchor.lower()

    if re.search(r"\.(png|jpe?g|gif|webp|svg|ico|css|js|mp4|woff2?|zip)$", low_url.split("?")[0]):
        return 0
    if any(
        skip in low_url
        for skip in ("/login", "/signin", "/signup", "/blog/", "/careers", "/jobs", "/pricing", "twitter.com", "x.com", "linkedin.com", "youtube.com", "facebook.com")
    ):
        return 0

    score = 0
    is_pdf_link = low_url.split("?")[0].endswith(".pdf") or ("drive.google.com" in low_url and "pdf" in low_anchor)
    if is_pdf_link:
        if any(k in low_url or k in low_anchor for k in ("iso", "soc", "cert", "security", "dpa", "privacy", "whitepaper", "bcp", "compliance", "pen", "audit")):
            score += 12
        else:
            return 0

    for kw in DISCOVERY_KEYWORDS:
        if kw in low_url:
            score += 4
        if kw in low_anchor:
            score += 3

    # Boost vendor-specific trust/status portals (ignore bare vendor marketing homepages like https://betterstack.com/)
    plat_tag, _ = detect_platform_fingerprint(url)
    if plat_tag:
        parsed_u = urllib.parse.urlparse(url)
        plat_host = parsed_u.netloc.lower().removeprefix("www.")
        plat_path = parsed_u.path.strip("/")
        bare_platform_roots = {
            "vanta.com", "drata.com", "safebase.io", "secureframe.com", "sprinto.com",
            "whistic.com", "conveyor.com", "onetrust.com", "statuspage.io",
            "instatus.com", "betterstack.com", "betteruptime.com", "cachethq.io",
        }
        if plat_host in bare_platform_roots and not plat_path:
            return 0
        score += 10

    # For GitHub links, only follow security advisories / SECURITY.md / legal docs (not random repos)
    if "github.com" in low_url:
        if any(k in low_url or k in low_anchor for k in ("security", "advisories", "dpa", "privacy", "legal", "compliance")):
            score += 5
        else:
            return 0

    if in_nav_footer and score > 0:
        score += 4

    host = urllib.parse.urlparse(url).netloc.lower()
    if any(host.startswith(p) for p in TRUST_HOST_PREFIXES):
        score += 3

    # External documentation platforms require clear TPRM/legal signal in URL or anchor text
    if is_external and not plat_tag and not is_pdf_link and score < 6:
        return 0

    return score


def fetch_nvd_cves(
    vendor_name: str,
    primary_domain: str,
    nvd_query: str | None = None,
    product_tokens: list[str] | None = None,
    timeout: float = 7.0,
) -> FetchedDocument:
    """Query the public NVD CVE API v2.0 (unauthenticated) and filter strictly for product matches."""
    query = (nvd_query or vendor_name).strip()
    encoded = urllib.parse.quote_plus(query)
    api_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={encoded}&resultsPerPage=15"
    fetched_at = now_london_str()
    ctx = ssl.create_default_context()

    domain_stem = primary_domain.split(".")[0].lower()
    tokens = [t.lower() for t in (product_tokens or []) if t.strip()]
    if not tokens:
        tokens = [vendor_name.lower(), domain_stem]
        if primary_domain:
            tokens.append(primary_domain.lower())
    ambiguous_words = {"linear", "cursor", "loom", "slack", "notion", "figma", "cal", "plausible"}

    req = urllib.request.Request(
        api_url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = getattr(resp, "status", 200)
            raw_bytes = resp.read(MAX_HTML_BYTES)
            payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            total_raw = int(payload.get("totalResults", 0))
            vulns = payload.get("vulnerabilities", [])

            matched_cves: list[dict[str, Any]] = []
            for item in vulns:
                cve = item.get("cve", {})
                cve_id = cve.get("id", "")
                descs = cve.get("descriptions", [])
                en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                low_desc = en_desc.lower()

                cpe_strings: list[str] = []
                for cfg in cve.get("configurations", []):
                    for node in cfg.get("nodes", []):
                        for cm in node.get("cpeMatch", []):
                            crit = cm.get("criteria", "").lower()
                            if crit:
                                cpe_strings.append(crit)
                ref_urls = [r.get("url", "").lower() for r in cve.get("references", [])]
                cpe_blob = " ".join(cpe_strings)
                ref_blob = " ".join(ref_urls)

                is_match = False
                for tok in tokens:
                    if not tok:
                        continue
                    if primary_domain.lower() in ref_blob:
                        is_match = True
                        break
                    if re.search(rf"cpe:2\.3:[aoh]:{re.escape(tok)}:", cpe_blob):
                        if tok not in ambiguous_words or any(
                            hint in low_desc or hint in ref_blob
                            for hint in (primary_domain.lower(), f"{tok}.com", f"{tok}.app", f"{tok}.so", f"{tok}.io", "workspace", "saas", "desktop", "client", "ai", "api", "sdk")
                        ):
                            is_match = True
                            break

                if not is_match:
                    continue

                severity = "UNKNOWN"
                score = None
                metrics = cve.get("metrics", {})
                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    entries = metrics.get(key)
                    if entries:
                        cvss = entries[0].get("cvssData", {})
                        severity = str(cvss.get("baseSeverity") or entries[0].get("baseSeverity") or "UNKNOWN").upper()
                        score = cvss.get("baseScore")
                        break

                matched_cves.append({
                    "id": cve_id,
                    "published": str(cve.get("published", ""))[:10],
                    "severity": severity,
                    "score": score,
                    "description": " ".join(en_desc.split())[:220],
                })

            summary_lines = [
                f"Live NVD CVE API v2.0 lookup for '{query}' (domain: {primary_domain}): "
                f"{total_raw} raw keyword hits returned; {len(matched_cves)} product-matched CVE(s) identified."
            ]
            for mc in matched_cves[:5]:
                sc = f" (CVSS {mc['score']})" if mc["score"] is not None else ""
                summary_lines.append(
                    f"{mc['id']} [{mc['severity']}{sc}, {mc['published']}]: {mc['description']}"
                )
            summary_text = "\n".join(summary_lines)
            return FetchedDocument(
                requested_url=api_url,
                final_url=api_url,
                http_status=status,
                outcome="ok",
                category="Vulnerability & Advisories",
                content_type="application/json",
                title=f"NVD CVE API v2.0 ({query})",
                extracted_text=summary_text,
                char_count=len(summary_text),
                note=f"Live NVD lookup complete: {len(matched_cves)} product-matched CVE(s) out of {total_raw} keyword hits.",
                fetched_at_london=fetched_at,
                discovery_source="nvd_api",
                pdf_metadata={"matched_cves": matched_cves, "total_raw_hits": total_raw},
                raw_bytes=raw_bytes,
            )
    except Exception as exc:
        return FetchedDocument(
            requested_url=api_url,
            final_url=api_url,
            http_status=None,
            outcome="error",
            category="Vulnerability & Advisories",
            content_type="application/json",
            title=f"NVD CVE API v2.0 ({query})",
            note=f"NVD API unavailable or rate-limited: {str(exc)[:140]}",
            fetched_at_london=fetched_at,
            discovery_source="nvd_api",
        )


def collect_vendor_evidence(
    request: TriageRequest,
    max_pages: int = 20,
    timeout: float = 6.0,
    time_budget: float = 20.0,
    include_nvd: bool = True,
    include_tls: bool = True,
) -> tuple[list[FetchedDocument], dict[str, Any]]:
    """Concurrently discover and fetch public TPRM & AI governance pages within a tight time budget."""
    started = time.monotonic()
    deadline = started + max(time_budget, 3.0)
    homepage = request.vendor_url.rstrip("/")
    primary_domain = registrable_domain(homepage)
    ssl_ctx = ssl.create_default_context()
    is_local = is_ip_or_localhost(primary_domain)

    seen_urls: set[str] = set()
    documents: list[FetchedDocument] = []
    tls_posture: dict[str, Any] = {}
    tls_doc: FetchedDocument | None = None

    def _remaining() -> float:
        return max(0.0, deadline - time.monotonic())

    def _req_timeout(cap: float | None = None) -> float:
        rem = _remaining()
        t = min(timeout, cap) if cap is not None else timeout
        return max(1.5, min(t, rem))

    def _canonical(u: str) -> str:
        parsed = urllib.parse.urlparse(u.strip())
        clean_path = parsed.path.rstrip("/") or ""
        q = f"?{parsed.query}" if parsed.query else ""
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{clean_path}{q}"

    def _enqueue(candidates: list[tuple[str, str]], target: list[tuple[str, str]]) -> None:
        for u, src in candidates:
            if not u or not u.startswith(("http://", "https://")):
                continue
            key = _canonical(u)
            if key not in seen_urls:
                seen_urls.add(key)
                target.append((u, src))

    # --- Wave 1 (Concurrent): Homepage + explicit extra URLs + security.txt + subdomain probes + robots/sitemap + TLS + NVD ---
    wave1_urls: list[tuple[str, str]] = []
    _enqueue([(homepage, "homepage")], wave1_urls)
    _enqueue([(u, "extra_url") for u in request.extra_urls], wave1_urls)
    if not is_local:
        _enqueue([(f"https://{primary_domain}/.well-known/security.txt", "well_known")], wave1_urls)
        # Only probe subdomains concurrently when running cold or with few seed URLs
        subdomain_list = SUBDOMAIN_PROBES if len(request.extra_urls) < 4 else ("trust", "status")
        _enqueue([(f"https://{sub}.{primary_domain}", "subdomain_probe") for sub in subdomain_list], wave1_urls)

    sitemap_hits: list[tuple[int, str]] = []

    with ThreadPoolExecutor(max_workers=10) as pool:
        url_futures = {
            pool.submit(
                fetch_url,
                u,
                _req_timeout(5.0 if src == "subdomain_probe" else timeout),
                ssl_ctx,
                src,
            ): (u, src)
            for u, src in wave1_urls[:max_pages]
        }
        sitemap_fut = (
            pool.submit(discover_sitemap_urls, homepage, primary_domain, _req_timeout(5.0), ssl_ctx)
            if not is_local
            else None
        )
        tls_fut = (
            pool.submit(inspect_tls_posture, homepage, _req_timeout(5.0))
            if (include_tls and not is_local)
            else None
        )
        nvd_fut = (
            pool.submit(
                fetch_nvd_cves,
                request.vendor_name,
                primary_domain,
                request.nvd_query,
                request.nvd_product_tokens,
                _req_timeout(7.0),
            )
            if include_nvd
            else None
        )

        for fut in as_completed(url_futures, timeout=max(2.0, _remaining() + 2.0)):
            try:
                doc = fut.result()
                # Suppress noisy DNS-not-found errors from speculative subdomain probes
                # unless the subdomain actually responded or was a detected platform
                if doc.discovery_source == "subdomain_probe" and doc.http_status is None and not doc.platform_tag:
                    continue
                documents.append(doc)
                if doc.final_url:
                    seen_urls.add(_canonical(doc.final_url))
            except Exception:
                continue

        if sitemap_fut is not None:
            try:
                sitemap_hits = sitemap_fut.result(timeout=max(0.5, _remaining()))
            except Exception:
                sitemap_hits = []

        if tls_fut is not None:
            try:
                tls_posture, tls_doc = tls_fut.result(timeout=max(0.5, _remaining()))
            except Exception:
                tls_posture, tls_doc = {}, None

        nvd_doc: FetchedDocument | None = None
        if nvd_fut is not None:
            try:
                nvd_doc = nvd_fut.result(timeout=max(1.0, _remaining()))
            except Exception:
                nvd_doc = None

    # --- Rank discovered links from Wave 1 (nav/footer + body + external docs + PDFs) + sitemap hits ---
    scored_candidates: list[tuple[int, str, str]] = []  # (score, url, source)
    for doc in documents:
        if not doc.discovered_links:
            continue
        for href, anchor, in_nav_footer in doc.discovered_links:
            score = _score_discovered_link(href, anchor, primary_domain, in_nav_footer=in_nav_footer)
            if score >= 4:
                src_lbl = "pdf_link" if href.lower().split("?")[0].endswith(".pdf") else ("nav/footer" if in_nav_footer else "page_link")
                scored_candidates.append((score, href, src_lbl))

    for sm_score, sm_url in sitemap_hits:
        scored_candidates.append((sm_score + 2, sm_url, "sitemap"))

    scored_candidates.sort(key=lambda item: item[0], reverse=True)

    # --- Wave 2 (Concurrent, bounded by remaining time budget and max_pages) ---
    remaining_pages = max(0, max_pages - len(documents))
    wave2_urls: list[tuple[str, str]] = []
    if remaining_pages > 0 and _remaining() > 1.5:
        _enqueue([(u, src) for _, u, src in scored_candidates], wave2_urls)
        # If cold domain yielded very few discovered links, add compact common public path probes
        if len(wave2_urls) < 5 and len(request.extra_urls) < 4 and not is_local:
            _enqueue([(f"https://{primary_domain}{p}", "common_path") for p in COMMON_PUBLIC_PATHS], wave2_urls)
        wave2_urls = wave2_urls[:remaining_pages]

    if wave2_urls and _remaining() > 1.2:
        w2_timeout = _req_timeout(timeout)
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = {pool.submit(fetch_url, u, w2_timeout, ssl_ctx, src): u for u, src in wave2_urls}
            try:
                for fut in as_completed(futs, timeout=max(1.5, _remaining())):
                    try:
                        doc = fut.result()
                        # Don't clutter log with 404s from speculative common_path guesses
                        if doc.discovery_source == "common_path" and doc.http_status == 404:
                            continue
                        documents.append(doc)
                        if doc.final_url:
                            seen_urls.add(_canonical(doc.final_url))
                    except Exception:
                        continue
            except TimeoutError:
                pass

    # --- Wave 3: Follow newly discovered public PDF certificate / DPA / whitepaper links (up to 4) ---
    pdf_candidates: list[tuple[str, str]] = []
    if _remaining() > 1.5:
        for doc in documents:
            for href, anchor, in_nav_footer in doc.discovered_links:
                if href.lower().split("?")[0].endswith(".pdf"):
                    if _score_discovered_link(href, anchor, primary_domain, in_nav_footer=in_nav_footer) >= 8:
                        _enqueue([(href, "pdf_link")], pdf_candidates)
        if pdf_candidates:
            with ThreadPoolExecutor(max_workers=4) as pool:
                futs = [pool.submit(fetch_url, u, _req_timeout(timeout), ssl_ctx, src) for u, src in pdf_candidates[:4]]
                try:
                    for fut in as_completed(futs, timeout=max(1.5, _remaining())):
                        try:
                            documents.append(fut.result())
                        except Exception:
                            continue
                except TimeoutError:
                    pass

    # Append live TLS observation and NVD lookup doc
    if tls_doc is not None:
        documents.append(tls_doc)
    if include_nvd and nvd_doc is not None:
        documents.append(nvd_doc)

    # Deduplicate by canonical final_url while keeping both TLS probe and homepage cleanly
    deduped: list[FetchedDocument] = []
    by_key: dict[tuple[str, str], FetchedDocument] = {}
    for doc in documents:
        # Keep tls_probe distinct from HTML homepage even though both reference https://<domain>
        slot = "tls_probe" if doc.discovery_source == "tls_probe" else "web"
        key = (_canonical(doc.final_url or doc.requested_url), slot)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = doc
            deduped.append(doc)
        elif doc.outcome == "ok" and existing.outcome != "ok":
            idx = deduped.index(existing)
            deduped[idx] = doc
            by_key[key] = doc

    return deduped, tls_posture
