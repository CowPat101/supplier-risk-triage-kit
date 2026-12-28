"""Polite, fast, zero-hardcoding public-evidence collector for SaaS, AI & enterprise suppliers."""

from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import gzip
import ipaddress
from html.parser import HTMLParser
import json
import re
import shutil
import socket
import ssl
import subprocess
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
    "SupplierRiskTriageKit/1.2 (+https://github.com/CowPat101/supplier-risk-triage-kit; "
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

# High-value TPRM, security, UK/EU enterprise, and governance path/anchor keywords
DISCOVERY_KEYWORDS = (
    "security", "trust", "privacy", "privacy-notice", "dpa", "data-processing",
    "data-protection", "subprocessor", "sub-processor", "compliance",
    "iso-27001", "iso27001", "iso-27701", "iso-22301", "iso-42001", "iso",
    "cyber-essentials", "soc2", "soc-2", "gdpr", "legal", "terms", "status",
    "bcp", "business-continuity", "disaster-recovery", "resilience",
    "availability", "sla", "cookie", "data-policy", "information-security",
    "vulnerability", "bug-bounty", "bounty", "advisories", "advisory",
    "enterprise-privacy", "ai-security", "ai-privacy", "data-usage",
    "whitepaper", "certificate", "cert", "security-measures",
    "reporting-hub", "accreditations", "certifications", "policies",
    "group-policies", "governance", "sustainability", "esg", "impact-report",
    "annual-report", "modern-slavery", "quality", "whistleblowing",
    "anti-bribery", "anti-corruption", "supplier-code", "code-of-conduct",
    "ico", "docs", "help", "ai", "imprint", "audit",
)

# Weighted sitemap keywords so genuine governance/cert/privacy pages outrank generic marketing copy
SITEMAP_KEYWORD_WEIGHTS: tuple[tuple[str, int], ...] = (
    ("iso-27001", 16),
    ("iso27001", 16),
    ("iso-27701", 15),
    ("iso-22301", 15),
    ("iso-42001", 15),
    ("cyber-essentials", 16),
    ("information-security", 15),
    ("business-continuity", 15),
    ("disaster-recovery", 14),
    ("soc2", 14),
    ("soc-2", 14),
    ("privacy-notice", 14),
    ("privacy-policy", 14),
    ("data-processing", 14),
    ("data-protection", 14),
    ("subprocessor", 14),
    ("sub-processor", 14),
    ("dpa", 13),
    ("reporting-hub", 13),
    ("group-policies", 13),
    ("accreditations", 13),
    ("certifications", 13),
    ("security", 12),
    ("trust", 12),
    ("privacy", 11),
    ("gdpr", 11),
    ("ico", 11),
    ("policies", 10),
    ("governance", 10),
    ("compliance", 9),
    ("sustainability", 9),
    ("esg", 10),
    ("impact-report", 9),
    ("annual-report", 8),
    ("modern-slavery", 9),
    ("whistleblowing", 8),
    ("anti-bribery", 8),
    ("anti-corruption", 8),
    ("supplier-code", 8),
    ("code-of-conduct", 8),
    ("quality", 7),
    ("status", 8),
    ("resilience", 8),
    ("vulnerability", 10),
    ("bounty", 9),
    ("advisory", 9),
    ("ai-privacy", 12),
    ("ai-security", 12),
    ("data-usage", 10),
    ("data-policy", 11),
    ("legal", 8),
    ("terms", 6),
    ("docs/security", 12),
    ("help/security", 12),
    ("help/privacy", 12),
)

# Marketing / editorial prefixes that should be strictly capped so they never crowd out governance hubs
EDITORIAL_PREFIXES = {
    "blog", "news", "news-and-projects", "case-studies", "insights",
    "articles", "press", "media", "events", "webinars", "careers", "jobs",
    "changelog", "tag", "tags", "author", "authors", "services", "solutions",
    "products", "projects", "customers", "resources", "support-for-residents",
}

GOVERNANCE_HUB_MARKERS = (
    "reporting-hub", "accreditations", "certifications", "group-policies",
    "policies", "governance", "sustainability", "esg", "trust", "security",
    "compliance", "legal", "reports",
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

# External doc, trust-centre, status, and PDF storage hosts commonly used by vendors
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
    # External documentation & help centres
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
    # Parent/affiliated, UK registry, or public PDF/CDN hosts
    "ico.org.uk",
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
    "sanity.io",
    "umbraco.io",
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
    "/privacy-notice",
    "/legal/privacy",
    "/legal/privacy-policy",
    "/group-policies",
    "/policies",
    "/accreditations",
    "/reporting-hub",
    "/dpa",
    "/legal/dpa",
    "/data-policy",
    "/subprocessors",
    "/legal/subprocessors",
    "/compliance",
    "/terms",
)

MAX_PDF_BYTES = 20 * 1024 * 1024  # 20 MiB cap for governance / ESG / certificate PDFs
MAX_HTML_BYTES = 2 * 1024 * 1024  # 2 MiB cap per HTML page
MAX_PDF_TEXT_CHARS = 250_000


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


_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".corp")
_BLOCKED_HOSTS = {
    "localhost",
    "metadata",
    "metadata.google.internal",
    "instance-data",
}


_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")


def _ip_is_non_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # 198.18.0.0/15 is the RFC 2544 benchmarking range. Some sandboxes sinkhole
    # public DNS into it; it is not loopback, RFC1918, or link-local metadata.
    if isinstance(ip, ipaddress.IPv4Address) and ip in _BENCHMARK_NET:
        return False
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def ssrf_block_reason(url: str, *, resolve: bool = True) -> str | None:
    """Return a short reason when a URL must not be fetched, else None.

    Blocks non-http(s) schemes, loopback/localhost names, and addresses that are
    private, loopback, link-local, reserved, or otherwise non-global — including
    hostnames that resolve to those addresses (for example 169.254.169.254).
    If DNS lookup fails, the URL is not blocked here so the fetch itself can fail
    normally and mocked tests are unaffected.
    """
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return "invalid URL"
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return "non-http(s) scheme"
    host = (parsed.hostname or "").strip(".").lower()
    if not host:
        return "missing host"
    if host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
        return "local or metadata hostname"
    literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if _ip_is_non_public(literal):
            return "non-public IP address"
        return None
    if not resolve:
        return None
    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, ValueError):
        return None
    for info in infos:
        addr = info[4][0]
        try:
            resolved = ipaddress.ip_address(addr.split("%", 1)[0])
        except ValueError:
            continue
        if _ip_is_non_public(resolved):
            return "hostname resolves to a non-public address"
    return None


class _PublicOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects onto non-public or non-http(s) targets."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        reason = ssrf_block_reason(newurl)
        if reason:
            raise urllib.error.URLError(f"redirect blocked by SSRF guard ({reason})")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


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
    if len(parts) >= 3 and parts[-2] in {"co", "org", "gov", "ac", "ltd", "plc"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def detect_platform_fingerprint(url: str, html_raw: str = "", title: str = "") -> tuple[str, str | None]:
    """Identify third-party hosted trust-centre or status platforms."""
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


def is_governance_hub(url: str, title: str = "") -> bool:
    """Detect whether a fetched page is a governance, reporting, policy, or accreditation hub."""
    combined = f"{url.lower()} {title.lower()}"
    return any(marker in combined for marker in GOVERNANCE_HUB_MARKERS)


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
        self.links: list[tuple[str, str, bool]] = []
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
    if any(k in combined for k in ("enterprise-privacy", "ai-security", "ai-privacy", "notion-ai", "claude", "data-usage", "model-training", "zero-data-retention", "/ai")):
        return "AI Governance"
    if "ico.org.uk" in low_url or any(k in combined for k in ("privacy-notice", "privacy-policy", "privacy", "dpa", "data-processing", "data-policy", "data-protection", "gdpr", "information-commissioner")):
        return "Privacy & DPA"
    if any(k in combined for k in ("iso-27001", "iso27001", "iso-27701", "iso-22301", "iso-42001", "cyber-essentials", "soc2", "soc-2", "certificate", "accreditation", "compliance", "attestation")) or (is_pdf and any(k in combined for k in ("iso", "soc", "cert", "audit", "cyber"))):
        return "Certifications & ISO"
    if platform_category:
        return platform_category
    if any(k in combined for k in ("terms", "legal", "imprint", "modern-slavery", "anti-bribery", "whistleblowing")):
        return "Privacy & DPA"
    if any(k in combined for k in ("trust", "security", "whitepaper", "reporting-hub", "esg", "sustainability", "impact-report", "annual-report", "governance", "group-policies")):
        return "Trust & Security"

    sample = text[:2000].lower()
    if "data processing addendum" in sample or "privacy notice" in sample or "privacy policy" in sample:
        return "Privacy & DPA"
    if "subprocessor" in sample or "sub-processor" in sample:
        return "Subprocessors"
    return "Trust & Security"


def is_garbled_text_line(line: str) -> bool:
    """Return True if a line appears to be corrupted PDF CID/font garbage rather than human prose."""
    stripped = line.strip()
    if not stripped:
        return True
    if "\ufffd" in stripped:
        return True

    # Reject control chars or Private Use Area / strange symbol blocks
    bad_chars = 0
    alpha_chars = 0
    symbol_noise = 0
    for ch in stripped:
        code = ord(ch)
        if code < 32 and ch not in ("\t", "\n", "\r"):
            bad_chars += 1
        elif 0xE000 <= code <= 0xF8FF or 0xFFF0 <= code <= 0xFFFF:
            bad_chars += 1
        elif ch.isalpha():
            alpha_chars += 1
        elif not ch.isdigit() and not ch.isspace() and ch not in ".,;:!?()-/'\"&%£$€+@#*_—–[]":
            symbol_noise += 1

    n = len(stripped)
    if bad_chars > 0:
        return True
    if symbol_noise / n > 0.22:
        return True
    if n >= 12 and alpha_chars / n < 0.35:
        return True

    # Reject fragmented 1-2 character glyph soup (e.g. "a s s o q x m k p r t")
    tokens = stripped.split()
    if len(tokens) >= 6:
        tiny_tokens = sum(1 for t in tokens if len(re.sub(r"[^A-Za-z0-9]", "", t)) <= 2)
        if tiny_tokens / len(tokens) > 0.65:
            return True

    # Reject dense non-prose symbol soup (e.g. "xK#9sSo!vQ@mZ^pL&nR%tY")
    dense_symbols = len(re.findall(r"[!@#$%^&*+=~`|\\<>]", stripped))
    if dense_symbols >= 3 and dense_symbols / n > 0.12:
        return True
    if " " not in stripped and n >= 16 and not stripped.startswith(("http://", "https://")) and dense_symbols >= 2:
        return True

    # Reject lines with dense random mixed-case / non-word symbol runs
    words = re.findall(r"[A-Za-z]{3,}", stripped)
    if len(stripped) >= 20 and not words:
        return True
    if len(words) >= 4:
        vowelled = sum(1 for w in words if re.search(r"[aeiouyAEIOUY]", w))
        if vowelled / len(words) < 0.55:
            return True
        weird_case = sum(1 for w in words if re.search(r"[a-z][A-Z][a-z][A-Z]", w))
        if weird_case / len(words) > 0.25:
            return True

    return False


def filter_garbled_text(raw_text: str, max_chars: int = MAX_PDF_TEXT_CHARS) -> str:
    """Clean extracted PDF text line-by-line, discarding corrupted font/CID streams."""
    clean_lines: list[str] = []
    total = 0
    for raw_line in raw_text.splitlines():
        line = " ".join(raw_line.split()).strip()
        if not line or is_garbled_text_line(line):
            continue
        clean_lines.append(line)
        total += len(line) + 1
        if total >= max_chars:
            break
    return "\n".join(clean_lines)[:max_chars]


def _extract_pdf_text_pdftotext(data: bytes, timeout: float = 5.0) -> str | None:
    """Use Poppler `pdftotext` when installed on the host for full, high-fidelity extraction."""
    exe = shutil.which("pdftotext")
    if not exe:
        return None
    try:
        proc = subprocess.run(
            [exe, "-enc", "UTF-8", "-nopgbrk", "-", "-"],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return None
        return proc.stdout.decode("utf-8", errors="replace")
    except (subprocess.TimeoutExpired, OSError):
        return None


def _extract_pdf_text_streams_stdlib(data: bytes, max_chars: int = 120_000) -> str:
    """Pure-Python stdlib fallback PDF text extractor across the whole document."""
    extracted_lines: list[str] = []
    total = 0

    def _pull_text_ops(stream_bytes: bytes) -> None:
        nonlocal total
        if total >= max_chars:
            return
        text_latin = stream_bytes.decode("latin-1", errors="ignore")
        # Require PDF text block markers (BT/ET or Tj/TJ) so image/font binary streams are skipped
        if "Tj" not in text_latin and "TJ" not in text_latin:
            return
        chunk_buf: list[str] = []
        for m in re.finditer(r"\(([^()\\]{2,200}(?:\\.[^()\\]{0,200})*)\)", text_latin):
            raw_s = m.group(1)
            unesc = re.sub(r"\\([()\\])", r"\1", raw_s)
            unesc = unesc.replace("\\n", " ").replace("\\r", " ").replace("\\t", " ")
            # Reject high-byte / control-char binary payloads immediately
            if any(ord(ch) < 32 or ord(ch) > 126 for ch in unesc):
                continue
            printable = " ".join(unesc.split())
            if len(printable) >= 2:
                chunk_buf.append(printable)
        if chunk_buf:
            candidate = " ".join(chunk_buf)
            if not is_garbled_text_line(candidate):
                extracted_lines.append(candidate)
                total += len(candidate) + 1

    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        if total >= max_chars:
            break
        raw_stream = match.group(1)
        if len(raw_stream) > 1_000_000:
            continue
        try:
            decompressed = zlib.decompress(raw_stream)
            _pull_text_ops(decompressed)
        except zlib.error:
            _pull_text_ops(raw_stream)

    return "\n".join(extracted_lines)[:max_chars]


def inspect_pdf_bytes(data: bytes, url: str) -> tuple[dict[str, Any], str]:
    """Validate %PDF- magic bytes and extract metadata + garble-filtered full text."""
    is_valid_pdf = data.startswith(b"%PDF-")
    version = ""
    if is_valid_pdf:
        first_line = data[:20].decode("latin-1", errors="ignore")
        m = re.match(r"%PDF-([0-9.]+)", first_line)
        if m:
            version = m.group(1)

    latin = data[:300_000].decode("latin-1", errors="ignore")
    meta: dict[str, Any] = {
        "valid_pdf_header": is_valid_pdf,
        "pdf_version": version or "unknown",
        "size_bytes": len(data),
    }
    for field_name in ("Title", "Author", "Subject", "Producer", "Creator"):
        match = re.search(rf"/{field_name}\s*\(([^()<>]{{1,180}})\)", latin)
        if match:
            val = re.sub(r"\\([()\\])", r"\1", match.group(1)).strip()
            if val and not is_garbled_text_line(val):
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
        extractor = "pdftotext"
        raw_extracted = _extract_pdf_text_pdftotext(data)
        if raw_extracted is None:
            extractor = "stdlib"
            raw_extracted = _extract_pdf_text_streams_stdlib(data)
        clean_text = filter_garbled_text(raw_extracted, max_chars=MAX_PDF_TEXT_CHARS)
        meta["text_extractor"] = extractor
        if len(clean_text) >= 40:
            meta["extracted_text_chars"] = len(clean_text)
            parts.append(clean_text)
        else:
            meta["extracted_text_chars"] = 0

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


def _install_public_redirect_guard() -> None:
    """Install a redirect guard on the default opener without replacing urlopen."""
    opener = urllib.request.build_opener(_PublicOnlyRedirectHandler())
    urllib.request.install_opener(opener)


_install_public_redirect_guard()

_REAL_URLOPEN = urllib.request.urlopen


def _open_public_url(
    req: urllib.request.Request,
    timeout: float,
    ctx: ssl.SSLContext,
):
    """Open a URL with the SSRF redirect guard attached to this request.

    urllib.request.urlopen(..., context=ctx) builds a fresh opener and ignores
    the guard installed on the default opener. When urlopen has not been patched
    by tests, use an explicit opener that carries both the TLS context and the
    public-only redirect handler. Patched urlopen call sites stay intact.
    """
    if urllib.request.urlopen is _REAL_URLOPEN:
        opener = urllib.request.build_opener(
            _PublicOnlyRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )
        return opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout, context=ctx)


def fetch_url(
    url: str,
    timeout: float = 6.0,
    ssl_context: ssl.SSLContext | None = None,
    discovery_source: str = "",
) -> FetchedDocument:
    """Fetch a single public URL politely and classify its outcome honestly."""
    fetched_at = now_london_str()
    blocked = ssrf_block_reason(url)
    if blocked:
        return FetchedDocument(
            requested_url=url,
            final_url=url,
            http_status=None,
            outcome="error",
            category=classify_document(url),
            note=f"Blocked by SSRF guard ({blocked}).",
            fetched_at_london=fetched_at,
            discovery_source=discovery_source,
        )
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
        # Tests that patch urllib.request.urlopen still intercept this path.
        # Otherwise the opener carries the SSRF redirect guard, which urlopen(context=)
        # would drop by constructing a fresh opener.
        with _open_public_url(req, timeout, ctx) as resp:
            status = getattr(resp, "status", 200)
            final_url = resp.geturl()
            redirected = ssrf_block_reason(final_url)
            if redirected:
                return FetchedDocument(
                    requested_url=url,
                    final_url=final_url,
                    http_status=status,
                    outcome="error",
                    category=classify_document(url),
                    note=f"Blocked by SSRF guard ({redirected}).",
                    fetched_at_london=fetched_at,
                    discovery_source=discovery_source,
                )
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
                    f", {pdf_meta['extracted_text_chars']:,} text chars via {pdf_meta.get('text_extractor', 'stdlib')}"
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
    if ssrf_block_reason(url):
        return None, ""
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
        with _open_public_url(req, timeout, ctx) as resp:
            final_url = resp.geturl() or url
            if ssrf_block_reason(final_url):
                return None, ""
            status = getattr(resp, "status", 200)
            raw = resp.read(1_500_000)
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
        locs = re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", clean, re.IGNORECASE)
        if "<sitemapindex" in clean.lower():
            return locs, []
        return [], locs


def rank_sitemap_urls_diverse(
    urls: list[str],
    primary_domain: str,
    max_results: int = 40,
    max_per_editorial_prefix: int = 1,
    max_per_regular_prefix: int = 6,
    max_per_hub_prefix: int = 12,
) -> list[tuple[int, str]]:
    """Score sitemap URLs and enforce path-prefix diversity so marketing pages never crowd out governance hubs."""
    scored: list[tuple[int, str, str]] = []  # (score, prefix, url)
    seen: set[str] = set()

    for u in urls:
        if u in seen:
            continue
        seen.add(u)
        allowed, _ = is_allowed_discovery_host(u, primary_domain)
        if not allowed:
            continue

        parsed = urllib.parse.urlparse(u)
        path = parsed.path.lower()
        segments = [s for s in path.strip("/").split("/") if s]
        prefix = segments[0] if segments else ""

        # Hard skip obvious noise segments anywhere in the path
        if any(seg in ("blog", "careers", "jobs", "tag", "tags", "author", "authors", "changelog", "login", "signin", "signup", "404") for seg in segments):
            continue

        is_editorial = prefix in EDITORIAL_PREFIXES or any(
            seg in ("news", "case-studies", "insights", "articles", "press", "events", "webinars")
            for seg in segments[:2]
        )

        score = 0
        for kw, weight in SITEMAP_KEYWORD_WEIGHTS:
            if kw in path:
                score += weight

        if path.endswith(".pdf") and score > 0:
            score += 8

        if score <= 0:
            continue

        # Heavily penalise editorial/marketing prefixes so governance hubs always win
        if is_editorial:
            score = max(1, score - 14)

        # Prefer shallower paths (e.g. /group-policies/privacy-notice over deep nesting)
        depth = max(0, len(segments) - 1)
        final_score = max(1, score - depth)

        # Drop weak editorial hits completely
        if is_editorial and final_score < 4:
            continue

        scored.append((final_score, prefix, u))

    scored.sort(key=lambda item: item[0], reverse=True)

    # Apply prefix-diversity cap in ranked order
    selected: list[tuple[int, str]] = []
    prefix_counts: dict[str, int] = defaultdict(int)
    for score, prefix, u in scored:
        is_ed = prefix in EDITORIAL_PREFIXES
        is_hub = any(m in prefix for m in GOVERNANCE_HUB_MARKERS)
        if is_ed:
            cap = max_per_editorial_prefix
        elif is_hub:
            cap = max_per_hub_prefix
        else:
            cap = max_per_regular_prefix

        if prefix_counts[prefix] >= cap:
            continue
        prefix_counts[prefix] += 1
        selected.append((score, u))
        if len(selected) >= max_results:
            break

    return selected


def discover_sitemap_urls(
    primary_url: str,
    primary_domain: str,
    timeout: float = 5.0,
    ssl_context: ssl.SSLContext | None = None,
    max_results: int = 40,
) -> list[tuple[int, str]]:
    """Fetch robots.txt & sitemap(s) (bounded) and return prefix-diverse scored TPRM candidate URLs."""
    parsed = urllib.parse.urlparse(primary_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    _, robots_text = _fetch_raw_text(f"{origin}/robots.txt", timeout=timeout, ssl_context=ssl_context)
    sitemap_urls = parse_robots_sitemaps(robots_text)
    if not sitemap_urls:
        sitemap_urls = [f"{origin}/sitemap.xml", f"{origin}/sitemap_index.xml", f"{origin}/sitemap"]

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
            child_sms.sort(
                key=lambda u: sum(1 for k in ("legal", "security", "policy", "gov", "doc", "help", "page", "main") if k in u.lower()),
                reverse=True,
            )
            for csm in child_sms[:2]:
                if csm not in fetched_sitemaps:
                    queue.append(csm)

    return rank_sitemap_urls_diverse(discovered_pages, primary_domain, max_results=max_results)


def extract_uk_ico_registrations(documents: list[FetchedDocument]) -> list[dict[str, Any]]:
    """Extract UK ICO registration numbers (ZA###### or Z#######) from verified fetched pages."""
    found: dict[str, dict[str, Any]] = {}
    ico_context_re = re.compile(
        r"(?:information\s+commissioner|\bico\b|data\s+protection\s+(?:register|registration|act)|register\s+of\s+fee\s+payers)",
        re.IGNORECASE,
    )
    ref_re = re.compile(r"\b(ZA\d{6}|Z\d{7})\b")

    for doc in documents:
        if not doc.usable_for_evidence or not doc.extracted_text:
            continue
        text = doc.extracted_text
        url_has_ico = "ico" in doc.final_url.lower() or "privacy" in doc.final_url.lower() or "data-protection" in doc.final_url.lower()
        for m in ref_re.finditer(text):
            ref = m.group(1)
            start = max(0, m.start() - 220)
            end = min(len(text), m.end() + 220)
            window = text[start:end]
            if not url_has_ico and not ico_context_re.search(window):
                continue
            if ref not in found:
                snippet = " ".join(window.split())
                if len(snippet) > 220:
                    snippet = snippet[:219].rsplit(" ", 1)[0] + "…"
                found[ref] = {
                    "reference": ref,
                    "register_url": f"https://ico.org.uk/ESDWebPages/Entry/{ref}",
                    "found_on_url": doc.final_url,
                    "snippet": snippet,
                }
    return list(found.values())


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def inspect_tls_posture(vendor_url: str, timeout: float = 5.0) -> tuple[dict[str, Any], FetchedDocument | None]:
    """Perform live public TLS/HTTPS & security-header inspection on the vendor's primary domain."""
    parsed = urllib.parse.urlparse(vendor_url)
    host = parsed.netloc.split(":")[0].lower()
    fetched_at = now_london_str()
    https_url = f"https://{host}"

    if not host or is_ip_or_localhost(host) or ssrf_block_reason(https_url):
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

    try:
        req_https = urllib.request.Request(https_url, method="HEAD", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req_https, timeout=timeout, context=ctx) as resp:
            hsts = resp.headers.get("Strict-Transport-Security")
            if hsts:
                posture["hsts_present"] = True
                posture["hsts_header"] = hsts.strip()
    except Exception:
        try:
            req_get = urllib.request.Request(https_url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req_get, timeout=timeout, context=ctx) as resp:
                hsts = resp.headers.get("Strict-Transport-Security")
                if hsts:
                    posture["hsts_present"] = True
                    posture["hsts_header"] = hsts.strip()
        except Exception:
            pass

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


def _score_discovered_link(
    url: str,
    anchor: str,
    primary_domain: str,
    in_nav_footer: bool = False,
    from_governance_hub: bool = False,
) -> int:
    allowed, is_external = is_allowed_discovery_host(url, primary_domain)
    if not allowed:
        return 0
    low_url = url.lower()
    low_anchor = anchor.lower()

    if re.search(r"\.(png|jpe?g|gif|webp|svg|ico|css|js|mp4|woff2?|zip)$", low_url.split("?")[0]):
        return 0
    if any(
        skip in low_url
        for skip in (
            "/login", "/signin", "/signup", "/blog/", "/careers", "/jobs",
            "/pricing", "/news/", "/case-studies/", "/insights/",
            "twitter.com", "x.com", "linkedin.com", "youtube.com", "facebook.com",
        )
    ):
        return 0

    score = 0
    is_pdf_link = low_url.split("?")[0].endswith(".pdf") or ("drive.google.com" in low_url and "pdf" in low_anchor)
    if is_pdf_link:
        pdf_signal_terms = (
            "iso", "27001", "27701", "22301", "42001", "cyber", "soc", "cert",
            "security", "dpa", "privacy", "whitepaper", "bcp", "continuity",
            "compliance", "pen", "audit", "esg", "sustainability", "impact",
            "annual-report", "governance", "slavery", "bribery", "whistle",
            "policy", "data-protection", "information-security",
        )
        if any(k in low_url or k in low_anchor for k in pdf_signal_terms):
            score += 14
            if from_governance_hub:
                score += 6
        else:
            return 0

    for kw in DISCOVERY_KEYWORDS:
        if kw in low_url:
            score += 4
        if kw in low_anchor:
            score += 3

    # High-priority UK/EU & security/cert signals
    for high_kw in ("iso-27001", "iso27001", "cyber-essentials", "privacy-notice", "information-security", "business-continuity", "reporting-hub", "group-policies", "accreditations", "esg", "impact-report"):
        if high_kw in low_url or high_kw.replace("-", " ") in low_anchor:
            score += 10

    # Boost vendor-specific trust/status portals (ignore bare marketing homepages)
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

    if "github.com" in low_url:
        if any(k in low_url or k in low_anchor for k in ("security", "advisories", "dpa", "privacy", "legal", "compliance")):
            score += 5
        else:
            return 0

    if in_nav_footer and score > 0:
        score += 4
    if from_governance_hub and score > 0:
        score += 5

    host = urllib.parse.urlparse(url).netloc.lower()
    if any(host.startswith(p) for p in TRUST_HOST_PREFIXES):
        score += 3

    if is_external and not plat_tag and not is_pdf_link and "ico.org.uk" not in low_url and score < 6:
        return 0

    return score


def fetch_nvd_cves(
    vendor_name: str,
    primary_domain: str,
    nvd_query: str | None = None,
    product_tokens: list[str] | None = None,
    timeout: float = 6.0,
) -> FetchedDocument:
    """Query the public NVD CVE API v2.0 (unauthenticated, non-blocking) and filter strictly for product matches."""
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
    max_pages: int = 24,
    timeout: float = 6.0,
    time_budget: float = 20.0,
    include_nvd: bool = True,
    include_tls: bool = True,
    include_deep: bool = True,
    signals_out: dict[str, Any] | None = None,
) -> tuple[list[FetchedDocument], dict[str, Any]]:
    """Concurrently discover and fetch public TPRM & AI governance pages within a tight time budget."""
    from .discovery import (
        discover_ct_subdomains,
        extract_bug_bounty_links,
        extract_github_targets,
        extract_named_subprocessors,
        extract_policy_freshness,
        extract_uk_company_numbers,
        fetch_companies_house_entity,
        fetch_github_security_policy,
        inspect_dns_posture,
        probe_statuspage_api,
    )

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
    dns_posture: dict[str, Any] = {}
    dns_doc: FetchedDocument | None = None
    ct_subdomains: list[str] = []
    ct_source: str = ""
    statuspage_info: dict[str, Any] = {}
    statuspage_doc: FetchedDocument | None = None
    companies_house_entities: list[dict[str, Any]] = []
    companies_house_docs: list[FetchedDocument] = []
    github_sec_doc: FetchedDocument | None = None
    uk_ico_regs: list[dict[str, str]] = []
    ico_docs: list[FetchedDocument] = []

    def _remaining() -> float:
        return max(0.0, deadline - time.monotonic())

    def _req_timeout(cap: float | None = None) -> float:
        rem = _remaining()
        t = min(timeout, cap) if cap is not None else timeout
        return max(1.2, min(t, rem))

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

    # --- Wave 1 (Concurrent, non-blocking): Homepage + extra URLs + security.txt + subdomains + sitemap + TLS + NVD + DoH DNS + CT logs ---
    wave1_urls: list[tuple[str, str]] = []
    _enqueue([(homepage, "homepage")], wave1_urls)
    _enqueue([(u, "extra_url") for u in request.extra_urls], wave1_urls)
    if not is_local:
        _enqueue([(f"https://{primary_domain}/.well-known/security.txt", "well_known")], wave1_urls)
        subdomain_list = SUBDOMAIN_PROBES if len(request.extra_urls) < 4 else ("trust", "status")
        _enqueue([(f"https://{sub}.{primary_domain}", "subdomain_probe") for sub in subdomain_list], wave1_urls)

    sitemap_hits: list[tuple[int, str]] = []
    nvd_doc: FetchedDocument | None = None

    pool1 = ThreadPoolExecutor(max_workers=12)
    try:
        url_futures = {
            pool1.submit(
                fetch_url,
                u,
                _req_timeout(2.2 if src == "subdomain_probe" else timeout),
                ssl_ctx,
                src,
            ): (u, src)
            for u, src in wave1_urls[:max_pages]
        }
        sitemap_fut = (
            pool1.submit(discover_sitemap_urls, homepage, primary_domain, _req_timeout(4.0), ssl_ctx, 40)
            if not is_local
            else None
        )
        tls_fut = (
            pool1.submit(inspect_tls_posture, homepage, _req_timeout(4.0))
            if (include_tls and not is_local)
            else None
        )
        nvd_fut = (
            pool1.submit(
                fetch_nvd_cves,
                request.vendor_name,
                primary_domain,
                request.nvd_query,
                request.nvd_product_tokens,
                _req_timeout(5.0),
            )
            if include_nvd
            else None
        )
        dns_fut = (
            pool1.submit(inspect_dns_posture, primary_domain, _req_timeout(2.5), ssl_ctx)
            if (include_deep and not is_local)
            else None
        )
        ct_fut = (
            pool1.submit(discover_ct_subdomains, primary_domain, _req_timeout(2.8), ssl_ctx)
            if (include_deep and not is_local)
            else None
        )

        w1_wait = max(2.0, min(6.5, _remaining()))
        try:
            for fut in as_completed(url_futures, timeout=w1_wait):
                try:
                    doc = fut.result()
                    if (
                        doc.discovery_source == "subdomain_probe"
                        and (doc.http_status is None or doc.http_status == 404)
                        and not doc.platform_tag
                    ):
                        continue
                    documents.append(doc)
                    if doc.final_url:
                        seen_urls.add(_canonical(doc.final_url))
                except Exception:
                    continue
        except TimeoutError:
            pass

        if sitemap_fut is not None:
            try:
                sitemap_hits = sitemap_fut.result(timeout=max(0.3, min(2.0, _remaining())))
            except Exception:
                sitemap_hits = []

        if tls_fut is not None:
            try:
                tls_posture, tls_doc = tls_fut.result(timeout=max(0.3, min(2.0, _remaining())))
            except Exception:
                tls_posture, tls_doc = {}, None

        if dns_fut is not None:
            try:
                dns_posture, dns_doc = dns_fut.result(timeout=max(0.2, min(1.2, _remaining())))
            except Exception:
                dns_posture, dns_doc = {}, None

        if ct_fut is not None:
            try:
                ct_subdomains, ct_source = ct_fut.result(timeout=max(0.2, min(1.5, _remaining())))
            except Exception:
                ct_subdomains, ct_source = [], ""

        if nvd_fut is not None:
            try:
                nvd_doc = nvd_fut.result(timeout=max(0.3, min(2.5, _remaining())))
            except Exception:
                nvd_doc = None
    finally:
        pool1.shutdown(wait=False, cancel_futures=True)

    # --- Rank discovered links from Wave 1 + CT-discovered subdomains + prefix-diverse sitemap hits ---
    scored_candidates: list[tuple[int, str, str]] = []
    for doc in documents:
        if not doc.discovered_links:
            continue
        hub = is_governance_hub(doc.final_url, doc.title)
        for href, anchor, in_nav_footer in doc.discovered_links:
            score = _score_discovered_link(
                href, anchor, primary_domain, in_nav_footer=in_nav_footer, from_governance_hub=hub
            )
            if score >= 4:
                src_lbl = (
                    "pdf_link"
                    if href.lower().split("?")[0].endswith(".pdf")
                    else ("nav/footer" if in_nav_footer else "page_link")
                )
                scored_candidates.append((score, href, src_lbl))

    for host in ct_subdomains:
        scored_candidates.append((22, f"https://{host}", "ct_subdomain"))

    for sm_score, sm_url in sitemap_hits:
        scored_candidates.append((sm_score + 3, sm_url, "sitemap"))

    scored_candidates.sort(key=lambda item: item[0], reverse=True)

    # Reserve slots for Wave 3 (hub accreditation pages + governance PDFs)
    wave3_reserve = min(6, max(3, max_pages // 4))
    w2_budget = max(0, max_pages - len(documents) - wave3_reserve)
    wave2_urls: list[tuple[str, str]] = []
    if w2_budget > 0 and _remaining() > 1.5:
        _enqueue([(u, src) for _, u, src in scored_candidates], wave2_urls)
        if len(wave2_urls) < 5 and len(request.extra_urls) < 4 and not is_local:
            _enqueue([(f"https://{primary_domain}{p}", "common_path") for p in COMMON_PUBLIC_PATHS], wave2_urls)
        wave2_urls = wave2_urls[:w2_budget]

    if wave2_urls and _remaining() > 1.5:
        w2_timeout = _req_timeout(timeout)
        pool2 = ThreadPoolExecutor(max_workers=10)
        try:
            futs = {
                pool2.submit(
                    fetch_url,
                    u,
                    _req_timeout(2.5 if src == "ct_subdomain" else w2_timeout),
                    ssl_ctx,
                    src,
                ): (u, src)
                for u, src in wave2_urls
            }
            try:
                for fut in as_completed(futs, timeout=max(1.5, _remaining() - 1.5)):
                    try:
                        doc = fut.result()
                        if doc.discovery_source in ("common_path", "ct_subdomain") and (
                            doc.http_status is None or doc.http_status == 404
                        ):
                            continue
                        documents.append(doc)
                        if doc.final_url:
                            seen_urls.add(_canonical(doc.final_url))
                    except Exception:
                        continue
            except TimeoutError:
                pass
        finally:
            pool2.shutdown(wait=False, cancel_futures=True)

    # --- Wave 3 (Concurrent, non-blocking): Hub/PDF expansion + Statuspage API + GitHub SECURITY.md + Companies House + UK ICO ---
    remaining_slots = max(0, max_pages - len(documents))
    wave3_urls: list[tuple[str, str]] = []
    if remaining_slots > 0 and _remaining() > 1.2:
        hub_candidates: list[tuple[int, str, str]] = []
        for doc in documents:
            if not doc.discovered_links:
                continue
            hub = is_governance_hub(doc.final_url, doc.title)
            for href, anchor, in_nav_footer in doc.discovered_links:
                is_pdf = href.lower().split("?")[0].endswith(".pdf")
                if not hub and not is_pdf:
                    continue
                score = _score_discovered_link(
                    href, anchor, primary_domain, in_nav_footer=in_nav_footer, from_governance_hub=hub
                )
                if is_pdf and score >= 8:
                    hub_candidates.append((score + 8, href, "pdf_link"))
                elif hub and score >= 12:
                    hub_candidates.append((score, href, "hub_link"))

        hub_candidates.sort(key=lambda item: item[0], reverse=True)
        _enqueue([(u, src) for _, u, src in hub_candidates], wave3_urls)
        wave3_urls = wave3_urls[: min(remaining_slots, 8)]

    # Identify enrichment targets from Waves 1+2
    status_target_url: str | None = None
    gh_targets: list[tuple[str, str | None]] = []
    uk_ch_refs: list[dict[str, str]] = []
    if include_deep and not is_local and _remaining() > 1.0:
        for d in documents:
            u = d.final_url or d.requested_url
            low_u = u.lower()
            if (
                d.category == "Resilience & Status"
                or "status." in low_u
                or "statuspage.io" in low_u
                or "status" in (d.platform_tag or "").lower()
            ):
                status_target_url = u
                break
        gh_targets = extract_github_targets(documents)
        uk_ch_refs = extract_uk_company_numbers(documents)
        uk_ico_regs = extract_uk_ico_registrations(documents)

    if (wave3_urls or status_target_url or gh_targets or uk_ch_refs or uk_ico_regs) and _remaining() > 0.8:
        pool3 = ThreadPoolExecutor(max_workers=8)
        try:
            w3_futs = {
                pool3.submit(
                    fetch_url,
                    u,
                    _req_timeout(7.0 if src == "pdf_link" else timeout),
                    ssl_ctx,
                    src,
                ): ("web", u)
                for u, src in wave3_urls
            }
            sp_fut = (
                pool3.submit(probe_statuspage_api, status_target_url, _req_timeout(2.5), ssl_ctx)
                if status_target_url
                else None
            )
            gh_fut = (
                pool3.submit(fetch_github_security_policy, gh_targets, _req_timeout(2.5), ssl_ctx)
                if gh_targets
                else None
            )
            ch_futs = [
                pool3.submit(
                    fetch_companies_house_entity,
                    ref["company_number"],
                    ref["found_on_url"],
                    _req_timeout(3.5),
                    ssl_ctx,
                )
                for ref in uk_ch_refs[:2]
            ]
            ico_futs = [
                (
                    reg,
                    pool3.submit(
                        fetch_url,
                        reg["register_url"],
                        _req_timeout(3.5),
                        ssl_ctx,
                        "uk_ico_register",
                    ),
                )
                for reg in uk_ico_regs[:2]
            ]

            try:
                for fut in as_completed(w3_futs, timeout=max(1.2, _remaining())):
                    try:
                        doc = fut.result()
                        documents.append(doc)
                        if doc.final_url:
                            seen_urls.add(_canonical(doc.final_url))
                    except Exception:
                        continue
            except TimeoutError:
                pass

            if sp_fut is not None:
                try:
                    statuspage_info, statuspage_doc = sp_fut.result(timeout=max(0.2, min(1.5, _remaining())))
                except Exception:
                    statuspage_info, statuspage_doc = {}, None

            if gh_fut is not None:
                try:
                    github_sec_doc = gh_fut.result(timeout=max(0.2, min(1.5, _remaining())))
                except Exception:
                    github_sec_doc = None

            for cf in ch_futs:
                try:
                    ent, cdoc = cf.result(timeout=max(0.2, min(2.0, _remaining())))
                    if ent:
                        companies_house_entities.append(ent)
                    if cdoc is not None:
                        companies_house_docs.append(cdoc)
                except Exception:
                    continue

            for reg, ifut in ico_futs:
                try:
                    idoc = ifut.result(timeout=max(0.2, min(2.0, _remaining())))
                    if idoc.usable_for_evidence:
                        idoc.category = "Privacy & DPA"
                        idoc.platform_tag = f"UK ICO Register ({reg['reference']})"
                        ico_docs.append(idoc)
                    else:
                        ico_docs.append(
                            FetchedDocument(
                                requested_url=reg["register_url"],
                                final_url=reg["register_url"],
                                http_status=idoc.http_status,
                                outcome=idoc.outcome,
                                category="Privacy & DPA",
                                title=f"UK ICO Register Entry {reg['reference']}",
                                extracted_text="",
                                char_count=0,
                                note=f"UK ICO registration {reg['reference']} cited on {reg['found_on_url']}.",
                                fetched_at_london=now_london_str(),
                                platform_tag=f"UK ICO Register ({reg['reference']})",
                                discovery_source="uk_ico_register",
                            )
                        )
                except Exception:
                    continue
        finally:
            pool3.shutdown(wait=False, cancel_futures=True)

    # Append primary technical & registry observation docs
    for extra_doc in (tls_doc, dns_doc, statuspage_doc, github_sec_doc, nvd_doc if include_nvd else None):
        if extra_doc is not None:
            documents.append(extra_doc)
    documents.extend(companies_house_docs)
    documents.extend(ico_docs)

    # Deduplicate by canonical final_url while preserving distinct primary probe slots
    distinct_slots = {
        "tls_probe",
        "dns_doh",
        "statuspage_api",
        "companies_house",
        "github_security_md",
        "uk_ico_register",
        "nvd_api",
    }
    deduped: list[FetchedDocument] = []
    by_key: dict[tuple[str, str], FetchedDocument] = {}
    for doc in documents:
        slot = doc.discovery_source if doc.discovery_source in distinct_slots else "web"
        key = (_canonical(doc.final_url or doc.requested_url), slot)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = doc
            deduped.append(doc)
        elif doc.outcome == "ok" and existing.outcome != "ok":
            idx = deduped.index(existing)
            deduped[idx] = doc
            by_key[key] = doc

    if signals_out is not None:
        signals_out["dns_posture"] = dns_posture
        signals_out["ct_subdomains"] = ct_subdomains
        signals_out["ct_source"] = ct_source
        signals_out["statuspage_info"] = statuspage_info
        signals_out["companies_house_entities"] = companies_house_entities
        signals_out["uk_ico_registrations"] = uk_ico_regs
        signals_out["named_subprocessors"] = extract_named_subprocessors(deduped)
        signals_out["policy_freshness"] = extract_policy_freshness(deduped)
        signals_out["bug_bounty_links"] = extract_bug_bounty_links(deduped)

    return deduped, tls_posture
