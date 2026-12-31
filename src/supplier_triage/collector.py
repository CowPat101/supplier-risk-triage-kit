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

import io
import logging
import unicodedata

from . import browser, catalogue, crawl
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

GOVERNANCE_HUB_MARKERS = (
    "accreditations", "certifications", "policies", "governance", "sustainability", "esg", "trust", "security",
    "compliance", "legal", "report",
)

TRUST_HOST_PREFIXES = ("trust.", "security.", "privacy.", "status.", "legal.", "compliance.")

SUBDOMAIN_PROBES = ("trust", "security", "compliance", "status", "legal")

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
    "wolfia.com",
    "intigriti.com",
    "yeswehack.com",
    # Public registries and file hosting any supplier can use
    "ico.org.uk",
    "ctfassets.net",
    "amazonaws.com",
    "cloudfront.net",
    "storage.googleapis.com",
    "drive.google.com",
    "docs.google.com",
    "blob.core.windows.net",
    "r2.dev",
    "sanity.io",
    "umbraco.io",
    "website-files.com",
    "hubspotusercontent.net",
)

# Fingerprints for third-party trust-centre & status platforms: (Label, host_patterns, html_patterns, category)
PLATFORM_FINGERPRINTS: tuple[tuple[str, tuple[str, ...], tuple[str, ...], str], ...] = (
    (
        "Vanta Trust Centre",
        ("vanta.com", "trust.vanta.com", "app.vanta.com"),
        ("vantatrust", "vanta-trust", "assets.vanta.com", "powered by vanta", "static.vanta.com", "cdn.vanta.com"),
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
        ("powered by safebase", "safebase-trust", "cdn.safebase.io", "app.safebase.io/assets", "app.safebase.io/api/share"),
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
        ("powered by conveyor", "cdn.conveyor.com", "status.conveyor.com/embed"),
        "Trust & Security",
    ),
    (
        "Wolfia Trust Centre",
        ("wolfia.com",),
        ("cdn.wolfia.com", "powered by wolfia"),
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

COMMON_PUBLIC_PATHS = {
    "trust": ("/trust", "/trust-center"),
    "security": ("/security",),
    "privacy": ("/privacy", "/privacy-policy"),
    "dpa": ("/dpa", "/legal/dpa"),
    "subprocessors": ("/subprocessors", "/legal/subprocessors"),
    "legal": ("/legal",),
}

MAX_PDF_BYTES = 20 * 1024 * 1024  # 20 MiB cap for governance / ESG / certificate PDFs
MAX_HTML_BYTES = 4 * 1024 * 1024  # 4 MiB cap per HTML page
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


class _BarredRedirect(Exception):
    """A redirect into a trust-centre platform the kit does not open."""

    def __init__(self, target: str, platform: str = "") -> None:
        super().__init__(target)
        self.target = target
        self.platform = platform


_CNAME_CACHE: dict[str, str] = {}
_CENTRE_HOST = re.compile(r"^(?:trust|trust-?cent(?:er|re)|security|compliance|assurance|portal)\.")


def cname_platform(host: str, timeout: float = 1.5, ssl_context: ssl.SSLContext | None = None) -> str:
    """The barred platform a supplier's subdomain points to in DNS, without opening the site."""
    host = (host or "").lower()
    if host in _CNAME_CACHE:
        return _CNAME_CACHE[host]
    if not _CENTRE_HOST.match(host) or host.count(".") < 2 or is_ip_or_localhost(host) or browser.platform_domain(host):
        return ""
    from .discovery import _query_doh
    found = ""
    try:
        for target in _query_doh(host, "A", timeout, ssl_context):
            on = browser.platform_domain(target.strip().rstrip("."))
            if on and on[0] in browser.NO_FETCH_PLATFORMS:
                found = on[0]
                break
    except Exception:
        return ""
    _CNAME_CACHE[host] = found
    return found


def cname_withheld(url: str, name: str, discovery_source: str = "") -> FetchedDocument:
    label = next((l for l, *_ in PLATFORM_FINGERPRINTS if l.lower().startswith(name)), f"{name.capitalize()} Trust Centre")
    return _withheld(url, url, None, label, browser.NO_RENDER_PLATFORMS[name][1], discovery_source=discovery_source)


class _PublicOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects onto non-public or non-http(s) targets."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        if browser.fetch_restriction("", newurl):
            raise _BarredRedirect(newurl)
        new_host = (urllib.parse.urlsplit(newurl).hostname or "").lower()
        barred = _CNAME_CACHE.get(new_host, "")
        if not barred and urllib.request.urlopen is _REAL_URLOPEN:
            barred = cname_platform(new_host, 1.5)
        if barred:
            raise _BarredRedirect(newurl, barred)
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

    variant = browser.platform_domain(host)
    if variant and host.removeprefix("www.") != variant[1]:
        for label, _hp, _tp, pref_cat in PLATFORM_FINGERPRINTS:
            if label.lower().startswith(variant[0]):
                return label, pref_cat
    for label, host_pats, html_pats, pref_cat in PLATFORM_FINGERPRINTS:
        if any(host == hp or host.endswith("." + hp) for hp in host_pats):
            # The platform's own marketing site is not a hosted trust centre.
            if host.removeprefix("www.") in {h for h in host_pats if h.count(".") == 1}:
                continue
            return label, pref_cat
        if html_raw and any(pat in sample_html for pat in html_pats):
            if label == "OneTrust Privacy Portal" and "privacyportal" not in low_url and "security" in low_url:
                continue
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
    variant = browser.platform_domain(host)
    if variant:
        return (host.removeprefix("www.") != variant[1]), True
    if any(host == h or host.endswith("." + h) for h in EXTERNAL_DOC_HOSTS):
        # A platform's own site, or a hosted code forge's legal pages, belongs to the host.
        bare = host.removeprefix("www.")
        path = parsed.path.lower().strip("/")
        if bare == "github.com" and path and path.split("/")[0] in ("customer-terms", "site", "site-policy", "security", "features", "enterprise", "trust-center", "legal"):
            return False, True
        if bare in {h for h in EXTERNAL_DOC_HOSTS if h.count(".") == 1} and bare not in (
                "github.com", "notion.so", "hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com", "ico.org.uk"):
            return False, True
        return True, True
    stem = primary_domain.split(".")[0].lower()
    if len(stem) >= 4 and not is_ip_or_localhost(primary_domain):
        other = registrable_domain(candidate_url).split(".")[0].lower()
        # The same brand on a related domain (a parent company or regional site).
        if other == stem or re.sub(r"[^a-z0-9]", "", other).startswith(re.sub(r"[^a-z0-9]", "", stem)):
            return True, True
    return False, True


def is_governance_hub(url: str, title: str = "") -> bool:
    """Detect whether a fetched page is a trust, legal, governance or accreditation hub."""
    role, score = crawl.classify(url, title.split("|")[0].strip())
    if role in crawl.ASSURANCE_ROLES | {"governance", "security_more", "privacy_more"} and score >= 24:
        return True
    host = urllib.parse.urlparse(url).netloc.lower()
    return host.startswith(TRUST_HOST_PREFIXES[:3] + TRUST_HOST_PREFIXES[4:])


_BARE_LINK = re.compile(r"(?i)^(?:here|(?:download|view|read|open|see|access|get)(?:\s+(?:the\s+)?(?:pdf|now|file|here|certificate|certification|report|document|full report|\(pdf\)))?\.?|pdf|\(pdf\)|click here|[↓↗→>»]+)?$")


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
        self.rows: list[list[str]] = []
        self._row: list[str] | None = None
        self._cell: list[str] | None = None
        self._recent = ""
        self.image_sections: list[str] = []
        self._fallback = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag == "script":
            self.script_count += 1
        if tag in ("iframe", "embed", "object") and not self._skip_depth:
            src = attr_map.get("src") or attr_map.get("data") or ""
            if src.split("?")[0].lower().endswith(".pdf"):
                self.links.append((urllib.parse.urljoin(self.base_url, src), attr_map.get("title", ""), False))
        if tag in SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return

        if tag == "tr":
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []
        if tag == "img" and not self._nav_footer_depth and len(self.image_sections) < 5 and re.match(
                r"(?i)(?:annex|schedule|appendix|exhibit|attachment)\s+\w{1,4}\b|(?:list of |authori[sz]ed |approved )?sub[- ]?processors", self._recent):
            self.image_sections.append(self._recent)
        if tag == "img" and self._in_a and attr_map.get("alt") and not self._fallback:
            self._fallback = attr_map["alt"]

        if tag in ("nav", "footer", "header") :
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
                self._fallback = attr_map.get("aria-label") or attr_map.get("title") or ""

        if tag in BLOCK_TAGS:
            self.text_parts.append("\n")
            if self._in_a:
                self._current_link_text.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth > 0:
            return

        if tag in ("nav", "footer", "header"):
            self._nav_footer_depth = max(0, self._nav_footer_depth - 1)

        if tag in ("td", "th") and self._row is not None and self._cell is not None:
            self._row.append(" ".join("".join(self._cell).split()))
            self._cell = None
        elif tag == "tr" and self._row is not None:
            if any(self._row) and len(self.rows) < 400:
                self.rows.append(self._row)
            self._row = None

        if tag == "title":
            self._in_title = False
        elif tag == "a" and self._in_a:
            raw = "".join(self._current_link_text)
            label = " ".join(raw.split())
            pieces = [" ".join(p.split()) for p in raw.split("\n") if p.strip()]
            if len(pieces) > 1 and len(label) > 70:
                label = pieces[0]
            if _BARE_LINK.match(label):
                is_file = self._current_href.lower().split("?")[0].endswith(".pdf")
                if self._fallback and not _BARE_LINK.match(self._fallback.strip()):
                    label = " ".join(self._fallback.split())
                elif is_file and self._recent and not self._recent.endswith((".", ",", ":", ";")) and not re.match(r"(?i)(?:please|you|to|for|click|view|see|or|if)\b", self._recent) and len(self._recent) <= 90 \
                        and not re.search(r"[“”\"]|\b(?:means|available at|located at|found at|is|at|of|the|here)$|\b(?:means|shall)\b", self._recent, re.I):
                    label = self._recent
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
        else:
            chunk = " ".join(data.split())
            if 4 <= len(chunk) <= 110 and not self._nav_footer_depth:
                self._recent = chunk
        if self._cell is not None:
            self._cell.append(data + " ")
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
    if any(k in combined for k in ("enterprise-privacy", "ai-security", "ai-privacy", "ai-governance", "ai-trust", "ai-policy", "data-usage", "model-training", "zero-data-retention", "/ai")):
        return "AI Governance"
    if "ico.org.uk" in low_url or any(k in combined for k in ("privacy-notice", "privacy-policy", "privacy", "dpa", "data-processing", "data-policy", "data-protection", "gdpr", "information-commissioner")):
        return "Privacy & DPA"
    if any(k in combined for k in ("iso-27001", "iso27001", "iso-27701", "iso-27017", "iso-27018", "iso-22301", "iso-42001", "cyber-essentials", "soc2", "soc-2", "certificate", "accreditation", "compliance", "attestation")) or (is_pdf and any(k in combined for k in ("iso", "soc", "cert", "audit", "cyber"))):
        return "Certifications & ISO"
    if platform_category:
        return platform_category
    if any(k in combined for k in ("terms", "legal", "imprint", "modern-slavery", "anti-bribery", "whistleblowing")):
        return "Privacy & DPA"
    if any(k in combined for k in ("trust", "security", "whitepaper", "esg", "sustainability", "impact-report", "annual-report", "governance")):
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


_FACT_LINE = re.compile(r"\d{1,4}[/.\-]\d{1,2}[/.\-]\d{1,4}|\b(?:19|20)\d\d\b|(?i:\b(?:no|nr|number|id|reg|registration|cert\w*|code)\b)\.?\s*[:#.]?\s*[A-Z0-9]*\d|^[A-Z0-9][A-Z0-9./\- ]{3,40}$")


def clean_pdf_text(raw_text: str, max_chars: int = MAX_PDF_TEXT_CHARS) -> str:
    """Clean text from a real PDF parser, keeping date and identifier lines the prose filter drops."""
    raw_text = unicodedata.normalize("NFKC", raw_text).replace("\u00ad", "").replace("\u200b", "")
    out, total = [], 0
    for raw_line in raw_text.splitlines():
        line = " ".join("".join(c for c in raw_line if c == " " or (c.isprintable() and not 0xE000 <= ord(c) <= 0xF8FF)).split())
        if not line:
            continue
        if is_garbled_text_line(line):
            keep = len(line) <= 120 and any(c.isdigit() for c in line) and _FACT_LINE.search(line) and not re.search(r"[!@$%^*=~<>{}|\\]", line)
            if not keep:
                continue
        out.append(line)
        total += len(line) + 1
        if total >= max_chars:
            break
    return "\n".join(out)[:max_chars]


def _extract_pdf_text_pypdf(data: bytes, meta: dict[str, Any], timeout: float = 5.0, max_pages: int = 45) -> str | None:
    """Pure-Python extraction that runs anywhere, including serverless hosts without Poppler."""
    try:
        from pypdf import PdfReader
    except ImportError:
        return None
    logging.getLogger("pypdf").setLevel(logging.CRITICAL)
    end = time.monotonic() + timeout
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            if not reader.decrypt(""):
                meta["unreadable"] = "The PDF is password-protected."
                return ""
        count = len(reader.pages)
        meta["estimated_pages"] = count
        info = reader.metadata or {}
        for key in ("Title", "Author", "Subject"):
            val = " ".join(str(info.get("/" + key) or "").split())[:180]
            if val and not is_garbled_text_line(val):
                meta[key.lower()] = val
        # A sample text layer is kept for long files: the opening pages plus the closing pages.
        pages = list(range(count)) if count <= max_pages else [*range(max_pages - 8), *range(count - 8, count)]
        parts, total, read = [], 0, 0
        for i in pages:
            if (time.monotonic() > end and read >= 2) or total > MAX_PDF_TEXT_CHARS:
                break
            try:
                t = reader.pages[i].extract_text() or ""
            except Exception:
                continue
            read += 1
            parts.append(t)
            total += len(t)
        meta["pages_read"] = read
        return "\n".join(parts)
    except Exception:
        return None


def pdf_reader() -> str:
    try:
        import pypdf
    except ImportError:
        return "pdftotext" if shutil.which("pdftotext") else "stdlib"
    try:
        import cryptography  # noqa: F401
        return f"pypdf {pypdf.__version__} (AES)"
    except ImportError:
        return f"pypdf {pypdf.__version__}"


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
    if not data.startswith(b"%PDF-") and 0 < data.find(b"%PDF-", 0, 1024):
        data = data[data.find(b"%PDF-"):]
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
    page_markers = len(re.findall(rb"/Type\s*/Page\b", data))
    if page_markers > 0:
        meta["estimated_pages"] = page_markers

    extractor, raw_extracted = "pypdf", None
    if is_valid_pdf:
        raw_extracted = _extract_pdf_text_pypdf(data, meta)
        if not (raw_extracted or "").strip() and not meta.get("unreadable"):
            alt = _extract_pdf_text_pdftotext(data)
            if alt is not None:
                extractor, raw_extracted = "pdftotext", alt
            elif raw_extracted is None:
                extractor, raw_extracted = "stdlib", _extract_pdf_text_streams_stdlib(data)

    filename = urllib.parse.urlparse(url).path.rsplit("/", 1)[-1] or "document.pdf"
    parts = [f"Public PDF document: {filename} ({len(data):,} bytes, PDF {meta['pdf_version']})."]
    if meta.get("title"):
        parts.append(f"PDF Title: {meta['title']}.")
    if meta.get("subject"):
        parts.append(f"PDF Subject: {meta['subject']}.")

    if is_valid_pdf:
        cleaner = filter_garbled_text if extractor == "stdlib" else clean_pdf_text
        clean_text = cleaner(raw_extracted or "", max_chars=MAX_PDF_TEXT_CHARS)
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

    if len(text) < 260 and script_count >= 1 and re.search(r"<noscript|type=[\"']?module|id=[\"']?(?:root|app|__next|__nuxt)\b|__next_data__", low_html) and len(html_raw) > 600:
        return "js_shell", f"JS-rendered SPA shell ({len(text)} extracted chars, {script_count} scripts); requires headless browser."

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


def _inflate(raw: bytes, encoding: str) -> bytes:
    """Undo transfer compression for binary bodies, which some hosts apply to PDFs."""
    enc = (encoding or "").lower()
    try:
        if ("gzip" in enc or raw[:2] == b"\x1f\x8b") and not raw.startswith(b"%PDF-"):
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, MAX_PDF_BYTES)
        if "deflate" in enc and not raw.startswith(b"%PDF-"):
            return zlib.decompressobj().decompress(raw, MAX_PDF_BYTES)
    except zlib.error:
        pass
    return raw


def _catalogue_text(cat: dict[str, Any]) -> str:
    lines = ["Trust and security centre"]
    lines += [f"Certification: {c['title']}" for c in cat.get("certifications", [])]
    lines += [c["title"] + (": " + c["description"] if c.get("description") else "") for c in cat.get("controls", [])]
    lines += [d["title"] for d in cat.get("documents", [])]
    subs = cat.get("subprocessors", [])
    if subs:
        lines.append("Subprocessors:")
        lines += [" - ".join(x for x in (s["name"], s.get("purpose", "")) if x) for s in subs]
    return "\n".join(lines)


def _withheld(url: str, final_url: str, status: int | None, platform_tag: str, terms: str, *, outcome: str = "blocked",
              content_type: str = "", discovery_source: str = "", fetched_at: str = "") -> FetchedDocument:
    """A page on a platform whose terms forbid automated reading. None of its content is kept."""
    return FetchedDocument(requested_url=url, final_url=final_url, http_status=status, outcome=outcome, category="Trust & Security",
                           content_type=content_type, note=f"{platform_tag}: {browser.NO_FETCH_REASON}",
                           fetched_at_london=fetched_at or now_london_str(), platform_tag=platform_tag,
                           discovery_source=discovery_source, unread_reason=browser.NO_FETCH_REASON, terms_url=terms)


def page_from_html(url: str, final_url: str, body_text: str, *, status: int = 200, content_type: str = "text/html",
                   discovery_source: str = "", fetched_at: str = "", rendered: bool = False) -> FetchedDocument:
    parser = SimpleHTMLTextExtractor(final_url)
    parser.feed(body_text)
    parser.close()
    title = parser.get_title()
    body = parser.get_text()
    text = body
    if parser.meta_description and parser.meta_description not in text:
        text = f"{parser.meta_description}\n{text}" if text else parser.meta_description

    platform_tag, plat_cat = detect_platform_fingerprint(final_url, body_text, title)
    shell_text = body if (parser.script_count and len(body) < 260 and len(body_text) > 600) else text
    outcome, note = detect_bot_or_js_shell(body_text, title, shell_text, parser.script_count)
    category = classify_document(final_url, title=title, text=text, platform_category=plat_cat)

    if not platform_tag and outcome == "js_shell":
        for name in sorted(browser.NO_FETCH_PLATFORMS):
            if browser.hosted_by(name, body_text):
                platform_tag, plat_cat = f"{name.capitalize()} Trust Centre", "Trust & Security"
                break
    rule = browser.fetch_restriction(platform_tag, final_url) if platform_tag else None
    if rule and (outcome == "js_shell" or browser.fetch_restriction("", final_url) or browser.hosted_by(rule[0], body_text)
                 or (browser.platform_domain(urllib.parse.urlsplit(final_url).hostname or "") or ("",))[0] == rule[0]):
        return _withheld(url, final_url, status, platform_tag, rule[1], outcome="js_shell" if outcome == "js_shell" else "blocked",
                         content_type=content_type, discovery_source=discovery_source, fetched_at=fetched_at)

    cat: dict[str, Any] = {}
    if outcome != "blocked" and discovery_source not in ("uk_ico_register",):
        role, score = crawl.classify(final_url)
        centre = (plat_cat == "Trust & Security") or role == "trust" or bool(re.search(r"(?i)trust ?cent(?:er|re)", title))
        if centre or (role in ("security", "compliance", "legal", "certificate", "subprocessors", "security_more") and score >= 40):
            try:
                cat = catalogue.read_catalogue(body_text, final_url, True)
            except Exception:
                cat = {}
            if cat and not centre and cat.get("source") != "embedded data":
                # Outside a trust centre only an explicit access gate marks a document list.
                cat = {} if cat.get("documents") and not any(d["access"] == "gated" for d in cat["documents"]) else \
                    ({**cat, "controls": [], "certifications": []} if cat.get("documents") or role == "subprocessors" else {})
            if cat.get("source") == "embedded data" or (cat and outcome == "js_shell"):
                extra = _catalogue_text(cat)
                text = extra if outcome != "ok" else f"{text}\n{extra}"
                outcome, note = "ok", ""
                if plat_cat == "Trust & Security" or role == "trust":
                    category = plat_cat or "Trust & Security"

    if platform_tag:
        if outcome == "ok":
            note = f"{platform_tag} detected and fetched cleanly."
        else:
            note = f"{platform_tag} detected — {note} Request SOC 2 / ISO pack directly via this portal."
    elif outcome == "ok":
        note = "Fetched cleanly."
    if rendered and outcome == "ok":
        note = "Read with a headless browser."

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
        fetched_at_london=fetched_at or now_london_str(),
        platform_tag=platform_tag,
        discovery_source=discovery_source,
        discovered_links=parser.links if outcome == "ok" else [],
        catalogue=cat if outcome == "ok" else {},
        table_rows=parser.rows,
        pdf_metadata={"image_sections": parser.image_sections} if parser.image_sections and outcome == "ok" else {},
        rendered=rendered,
    )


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
    rule = browser.fetch_restriction("", url)
    if rule:
        return _withheld(url, url, None, detect_platform_fingerprint(url)[0], rule[1], discovery_source=discovery_source, fetched_at=fetched_at)
    if browser.login_gated(url):
        doc = _withheld(url, url, None, detect_platform_fingerprint(url)[0], "", discovery_source=discovery_source, fetched_at=fetched_at)
        doc.unread_reason = doc.note = browser.LOGIN_GATED_REASON
        return doc
    ctx = ssl_context or ssl.create_default_context()
    if urllib.request.urlopen is _REAL_URLOPEN and discovery_source not in ("homepage", "well_known"):
        barred = cname_platform(urllib.parse.urlsplit(url).hostname or "", min(1.5, timeout), ctx)
        if barred:
            return cname_withheld(url, barred, discovery_source)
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
            rule = browser.fetch_restriction("", final_url)
            if rule:
                return _withheld(url, final_url, status, detect_platform_fingerprint(final_url)[0], rule[1],
                                 content_type=content_type, discovery_source=discovery_source, fetched_at=fetched_at)
            content_encoding = resp.headers.get("Content-Encoding", "")

            low_type = content_type.lower()
            is_pdf = ("application/pdf" in low_type or final_url.lower().split("?")[0].endswith(".pdf")
                      or url.lower().split("?")[0].endswith(".pdf"))
            binary = any(t in low_type for t in ("octet-stream", "force-download", "x-download", "binary")) or not low_type
            max_bytes = MAX_PDF_BYTES if (is_pdf or binary) else MAX_HTML_BYTES
            raw_bytes = resp.read(max_bytes)
            if is_pdf or binary or raw_bytes[:2] == b"\x1f\x8b" and "html" not in low_type:
                body_bytes = _inflate(raw_bytes, content_encoding)
                if body_bytes[:1024].find(b"%PDF-") >= 0 and (body_bytes.startswith(b"%PDF-") or is_pdf or binary):
                    is_pdf, raw_bytes = True, body_bytes
                elif is_pdf and "application/pdf" not in low_type and "html" in low_type:
                    is_pdf = False
                elif is_pdf:
                    raw_bytes = body_bytes
            truncated = is_pdf and len(raw_bytes) >= MAX_PDF_BYTES

            if is_pdf:
                disposition = resp.headers.get("Content-Disposition", "") or ""
                m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]{1,160})", disposition if isinstance(disposition, str) else "")
                name_url = final_url
                pdf_meta, summary_text = inspect_pdf_bytes(raw_bytes, name_url)
                served_name = urllib.parse.unquote(m[1]) if m else urllib.parse.unquote(name_url.split("?")[0].rsplit("/", 1)[-1])
                if served_name:
                    pdf_meta["served_name"] = served_name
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
                title = str(pdf_meta.get("title") or urllib.parse.urlparse(name_url).path.rsplit("/", 1)[-1])
                if crawl.is_signed(final_url):
                    final_url = crawl.stable_url(final_url, url)
                unread = ""
                if not pdf_meta.get("extracted_text_chars"):
                    unread = pdf_meta.get("unreadable") or ("The PDF is larger than the download limit." if truncated
                                                            else "This PDF has no readable text; it looks like a scanned image. Open it to check the details.")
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
                    category=classify_document(final_url, title=f"{title} {served_name}", text=summary_text, is_pdf=True),
                    content_type=content_type,
                    title=title,
                    extracted_text=summary_text,
                    char_count=len(summary_text),
                    note=f"Public PDF fetched ({len(raw_bytes):,} bytes{extra_txt}).",
                    fetched_at_london=fetched_at,
                    is_pdf=True,
                    pdf_metadata=pdf_meta,
                    unread_reason=unread,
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
            return page_from_html(url, final_url, body_text, status=status, content_type=content_type,
                                  discovery_source=discovery_source, fetched_at=fetched_at)

    except _BarredRedirect as exc:
        target = exc.target
        if exc.platform:
            doc = cname_withheld(target, exc.platform, discovery_source)
            doc.requested_url = url
            return doc
        return _withheld(url, target, None, detect_platform_fingerprint(target)[0], browser.fetch_restriction("", target)[1],
                         discovery_source=discovery_source, fetched_at=fetched_at)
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
    if ssrf_block_reason(url) or browser.fetch_restriction("", url):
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
    """Score sitemap URLs with the shared planner, capping each section so one area cannot dominate."""
    scored: list[tuple[int, str, str, str]] = []
    seen: set[str] = set()
    for u in urls:
        allowed, _ = is_allowed_discovery_host(u, primary_domain)
        if not allowed:
            continue
        role, score = crawl.classify(u)
        if score < 20:
            continue
        segs, _foreign = crawl._strip_locale(crawl.segments(u))
        key = crawl.canonical(u)
        if not _foreign and segs:
            key = re.sub(r"/(?:intl/)?en(?:[-_][a-z]{2,4})?(?=/)", "", key, count=1, flags=re.I)
        if key in seen:
            continue
        seen.add(key)
        scored.append((score, segs[0].lower() if segs else "", u, key))
    scored.sort(key=lambda item: (-item[0], len(item[2])))
    selected: list[tuple[int, str]] = []
    counts: dict[str, int] = defaultdict(int)
    for score, prefix, u, _ in scored:
        cap = max_per_editorial_prefix if prefix in crawl._SOFT_NOISE else (
            max_per_hub_prefix if any(m in prefix for m in GOVERNANCE_HUB_MARKERS) or prefix in ("about", "company") else max_per_regular_prefix)
        if counts[prefix] >= cap:
            continue
        counts[prefix] += 1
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
            def _sm_rank(u: str) -> int:
                low = urllib.parse.urlparse(u).path.lower()
                if re.search(r"blog|news|post|product|video|image|author|tag|categor|event|glossary|template|integration|customer", low):
                    return -1
                if re.search(r"(?:^|[/_-])(?:de|fr|es|it|pt|ja|nl|zh|ko)(?:[-_][a-z]{2})?(?:[/_.-]|$)", low):
                    return -1
                return next((w for k, w in (("legal", 9), ("trust", 9), ("security", 8), ("polic", 8), ("compliance", 8), ("page", 5),
                                            ("static", 5), ("main", 4), ("web", 4), ("en", 0)) if k in low), 1)
            child_sms.sort(key=_sm_rank, reverse=True)
            for csm in child_sms[:3]:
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
                raw_sans = [
                    str(val).strip().lower().rstrip(".")
                    for kind, val in cert.get("subjectAltName", ())
                    if kind == "DNS" and val and not str(val).strip().startswith("*.")
                ]
                if raw_sans:
                    reg_dom = registrable_domain(https_url)
                    own_sans = [n for n in dict.fromkeys(raw_sans) if n == reg_dom or n.endswith("." + reg_dom)]
                    other_sans = [n for n in dict.fromkeys(raw_sans) if n not in own_sans]
                    posture["san_names"] = (own_sans + other_sans)[:64]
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
    return _plan_link(url, anchor, primary_domain, in_nav_footer, from_governance_hub)[1]


def role_ok(doc: FetchedDocument) -> bool:
    return bool(doc.platform_tag or doc.catalogue or crawl.classify(doc.final_url)[0] or crawl.role_of(doc.title.split("|")[0].split(" - ")[0])[0])


def _plan_link(url: str, anchor: str, primary_domain: str, in_nav_footer: bool = False, from_hub: bool = False) -> tuple[str, int]:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return "", 0
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return "", 0
    allowed, is_external = is_allowed_discovery_host(url, primary_domain)
    path = parsed.path.lower().strip("/")
    is_file = path.endswith(".pdf")
    if not allowed:
        # Certificate files are sometimes served from another host.
        stem = re.sub(r"[^a-z0-9]", "", primary_domain.split(".")[0])
        own_file = is_file and from_hub and len(stem) >= 4 and stem in re.sub(r"[^a-z0-9]", "", path.rsplit("/", 1)[-1]) \
            and crawl.classify(url, anchor)[0] in ("dpa", "subprocessors", "security")
        if not own_file and (not is_file or not (from_hub and crawl.classify(url, anchor)[0] == "certificate")):
            return "", 0
        if re.search(r"\b(?:hosting|provider|data ?cent)", crawl.words(path + " " + anchor)):
            return "", 0
        return crawl.classify(url, anchor, in_nav=in_nav_footer, from_hub=from_hub, external=True)
    role, score = crawl.classify(url, anchor, in_nav=in_nav_footer, from_hub=from_hub, external=is_external)
    if not is_external:
        return role, score
    plat, plat_cat = detect_platform_fingerprint(url)
    host = parsed.netloc.lower().removeprefix("www.")
    if plat_cat == "Trust & Security" and (score < 100):
        if not path or re.search(r"trust|share|profile|portal", f"{host}/{path} {anchor.lower()}"):
            stem = primary_domain.split(".")[0]
            if stem in url.lower() or role in crawl.ASSURANCE_ROLES or not role:
                return "trust", 100
    if plat_cat == "Resilience & Status" and host.count(".") >= 2 and not path:
        return "sla", 50
    if host == "ico.org.uk":
        return ("registry", 30) if "register" in path and path.rsplit("/", 1)[-1][:1] == "z" else ("", 0)
    if path.endswith(".pdf"):
        return role, score
    stem = re.sub(r"[^a-z0-9]", "", primary_domain.split(".")[0])
    if stem not in re.sub(r"[^a-z0-9]", "", url.lower()) and len(stem) >= 3:
        return "", 0  # another organisation's page on a shared host
    if role in crawl.ASSURANCE_ROLES:
        return role, score
    return "", 0


def docs_host(doc, domain: str) -> str:
    """The documentation or help-centre host the page links to."""
    linked = []
    for href, _, _ in (doc.discovered_links if doc is not None else []):
        try:
            h = (urllib.parse.urlparse(href).hostname or "").lower()
        except ValueError:
            continue
        if h.endswith("." + domain) and h not in linked and not re.search(r"/wiki(?:/|$)", href):
            linked.append(h)
    for sub in ("docs", "documentation", "help", "support", "kb", "knowledge", "helpdesk", "developers"):
        if f"{sub}.{domain}" in linked:
            return f"{sub}.{domain}"
    return ""


_DOCS_AREA = re.compile(r"/(?:legal|trust|compliance|security-and-compliance|security-compliance|privacy-and-security|security-and-privacy|security-privacy|privacy-security|trust-and-security|security-and-trust|trust-and-safety)(?:/|$)")
_DOCS_PAGE = re.compile(r"(?:^| )(?:(?:security|privacy|data|trust) (?:and )?(?:security|privacy|compliance|trust)(?: (?:information|overview|faqs?|at \w+))?|"
                        r"(?:security|compliance|trust) (?:overview|faqs?|information|statement|white ?paper|certifications?)|trust cent(?:er|re)|"
                        r"(?:our |security )?certifications?(?: and compliance)?|sub ?processors?(?: list)?|data processing (?:agreement|addendum)|dpa)$")


def docs_hits(hits: list[tuple[int, str]], limit: int = 2) -> list[tuple[int, str, str]]:
    """The few pages of a documentation site that describe the supplier's own assurance."""
    out = []
    for score, u in hits:
        role = crawl.classify(u)[0]
        segs = crawl.segments(u)
        last = crawl.words(segs[-1]) if segs else ""
        if role not in ("compliance", "trust", "security", "dpa", "subprocessors", "certificate", "security_more") or crawl.is_niche(u):
            continue
        if _DOCS_AREA.search(u.lower()) and role != "security_more":
            out.append((0, -score, u, role))
        elif len(last.split()) <= 6 and _DOCS_PAGE.search(last) and not re.search(r"\b(?:how|set|setting|configure|enable|manage|add)\b", last) \
                and not any(s.lower() in ("category", "categories", "collection", "collections", "section", "sections") for s in segs[:-1]):
            out.append((1, -score, u, role))
    return [(max(-s, 70), u, r) for _, s, u, r in sorted(out)[:limit]]


def text_links(doc: FetchedDocument) -> list[tuple[str, str, bool]]:
    """Addresses written out in a PDF, which has no clickable links to harvest."""
    if not doc.is_pdf or not doc.extracted_text:
        return []
    found = dict.fromkeys(m.rstrip(".,;:)") for m in re.findall(r"https?://[^\s<>\"'()\[\]]{4,200}", doc.extracted_text[:150000]))
    return [(u, "", False) for u in list(found)[:60] if crawl.classify(u)[0] in ("dpa", "subprocessors", "security", "trust", "privacy")]


def catch_all_redirect(doc, primary_domain: str) -> bool:
    """A guessed subdomain bounced to app.example.com/<guess>/ is a catch-all route, not that service."""
    if doc.discovery_source not in ("subdomain_probe", "subdomain_discovery") or doc.platform_tag or doc.outcome != "js_shell":
        return False
    a, b = urllib.parse.urlsplit(doc.requested_url), urllib.parse.urlsplit(doc.final_url or "")
    src, dst = (a.hostname or ""), (b.hostname or "").removeprefix("www.")
    guess = src.split(".")[0]
    return dst != src and dst.endswith("." + primary_domain) and b.path.strip("/").lower() == guess


def alternate_host(url: str, primary_domain: str) -> str:
    """The www form of an apex address, or the apex form of a www address."""
    p = urllib.parse.urlparse(url)
    host = p.netloc.lower()
    if host == primary_domain:
        other = "www." + host
    elif host == "www." + primary_domain:
        other = primary_domain
    else:
        return ""
    return urllib.parse.urlunparse(p._replace(netloc=other))


def entry_failed(doc: FetchedDocument | None) -> bool:
    return doc is None or (not doc.terms_url and (doc.outcome in ("timeout", "error", "blocked") or (doc.http_status or 0) >= 500))


_FILE_KINDS = re.compile(r"2700|2701|2770|4200|2230|\bsoc\s*[123]|cyber\s*essentials|\bpci|csa\s*star|pen(?:etration)?\s*test|caiq|insurance|"
                         r"incident|continuity|disaster|resilience|\bbcp|security|white\s*paper|\bdpa\b|data\s*processing|sub\s*processors?|disclosure|"
                         r"certific|attestation|organi[sz]ational|data\s*handling")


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
                        # The same corroboration rule applies to every supplier name.
                        if product_tokens or any(
                            hint in low_desc or hint in ref_blob
                            for hint in (primary_domain.lower(), f"{tok}.com", f"{tok}.app", f"{tok}.io", "workspace", "saas", "desktop", "client", "api", "sdk", " ai ", "web app", "plugin", "cloud")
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
        discover_subdomains,
        extract_bug_bounty_links,
        extract_github_targets,
        extract_named_subprocessors,
        extract_policy_freshness,
        extract_uk_company_numbers,
        fetch_companies_house_entity,
        fetch_github_security_policy,
        filter_high_signal_subdomains,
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
    dns_subdomains: list[str] = []
    sub_status_box: dict[str, Any] = {}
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
        return crawl.canonical(u)

    def _enqueue(candidates: list[tuple[str, str]], target: list[tuple[str, str]]) -> None:
        for u, src in candidates:
            if not u or not u.startswith(("http://", "https://")):
                continue
            key = _canonical(u)
            if key not in seen_urls:
                seen_urls.add(key)
                target.append((u, src))

    # --- Wave 1 (Concurrent, non-blocking): Homepage + extra URLs + security.txt + subdomains + sitemap + TLS + NVD + DoH DNS + direct subdomain DNS ---
    wave1_urls: list[tuple[str, str]] = []
    _enqueue([(homepage, "homepage")], wave1_urls)
    _enqueue([(u, "extra_url") for u in request.extra_urls], wave1_urls)
    if not is_local:
        _enqueue([(f"https://{primary_domain}/.well-known/security.txt", "well_known")], wave1_urls)
        subdomain_list = SUBDOMAIN_PROBES if len(request.extra_urls) < 4 else ("trust", "status")
        _enqueue([(f"https://{sub}.{primary_domain}", "subdomain_probe") for sub in subdomain_list], wave1_urls)

    sitemap_hits: list[tuple[int, str]] = []
    render_pool = ThreadPoolExecutor(max_workers=2)
    renders: dict[str, Any] = {}
    skipped_stages: list[str] = []
    can_render = browser.available() and not is_local

    def _render(doc: FetchedDocument) -> FetchedDocument:
        cap = max(2.0, min(browser.RENDER_CAP, _remaining() + 3.0))
        got = browser.render(doc.final_url, cap)
        if not got.get("html"):
            doc.unread_reason = f"The page only loads with JavaScript and rendering failed ({got.get('error', 'no content')})."
            return doc
        final = got.get("url") or doc.final_url
        if ssrf_block_reason(final, resolve=False) or not final.startswith(("http://", "https://")):
            final = doc.final_url
        plat, _ = detect_platform_fingerprint(final, got["html"])
        rule = browser.platform_restriction(plat, final)
        new = page_from_html(doc.requested_url, final, got["html"], discovery_source=doc.discovery_source, rendered=True)
        if rule:
            doc.platform_tag, doc.terms_url = plat, rule[1]
            doc.unread_reason = "The page only loads with JavaScript, and the platform's terms do not allow automated reading."
            return doc
        if new.outcome != "ok" or len(new.extracted_text) < 200:
            doc.unread_reason = "The page only loads with JavaScript and showed no readable content."
            return doc
        new.link_title = doc.link_title
        return new

    def _consider_render(doc: FetchedDocument, role: str = "") -> None:
        if doc.outcome != "js_shell" or doc.terms_url:
            return
        rule = browser.platform_restriction(doc.platform_tag, doc.final_url)
        if rule:
            doc.terms_url = rule[1]
            doc.unread_reason = "The page only loads with JavaScript, and the platform's terms do not allow automated reading."
            return
        r, score = crawl.classify(doc.final_url or doc.requested_url, doc.link_title)
        wanted = (role or r) in crawl.ASSURANCE_ROLES and (score >= 50 or not r) or doc.discovery_source == "homepage" \
            or "Trust" in (doc.platform_tag or "")
        if not wanted:
            return
        if doc.discovery_source in ("common_path", "subdomain_discovery") and not doc.title:
            return
        target = urllib.parse.urlparse(doc.final_url)
        if re.search(r"(?i)(?:^|/)(?:log-?in|sign-?in|sign-?up|oauth2?|auth|authorize|sso|settings)(?:/|$)", target.path) \
                or re.match(r"(?i)(?:app|auth|login|sso|accounts?)\.", target.netloc) or "client_id=" in target.query:
            return
        if not can_render:
            doc.unread_reason = "The page only loads with JavaScript, which this deployment cannot run."
        elif _remaining() < 2.0:
            doc.unread_reason = "The page only loads with JavaScript and time ran out before rendering."
        elif len(renders) >= 4:
            doc.unread_reason = "The page only loads with JavaScript; the limit on rendered pages was reached."
        else:
            renders[_canonical(doc.requested_url)] = render_pool.submit(_render, doc)

    nvd_doc: FetchedDocument | None = None
    enrichment_unavailable = False
    dns_status_box: dict[str, str] = {}
    dns_lookup_state = "unavailable"
    sub_result_meta: dict[str, Any] = {"status": "unavailable", "source": "", "wildcard": False, "barred_cnames": {}}
    bg_pool = ThreadPoolExecutor(max_workers=2) if ((include_deep and not is_local) or include_nvd) else None

    pool1 = ThreadPoolExecutor(max_workers=12)
    try:
        url_futures = {
            pool1.submit(
                fetch_url,
                u,
                _req_timeout(3.0 if src == "subdomain_probe" else timeout),
                ssl_ctx,
                src,
            ): (u, src)
            for u, src in wave1_urls[:max_pages]
        }
        docs_fut = None

        def _start_docs(d):
            nonlocal docs_fut
            if docs_fut is None and d is not None and not is_local and include_deep and _remaining() > 8:
                h = docs_host(d, primary_domain)
                if h:
                    dpool = ThreadPoolExecutor(max_workers=1)
                    docs_fut = dpool.submit(discover_sitemap_urls, f"https://{h}", primary_domain, _req_timeout(4.0), ssl_ctx, 40)
                    dpool.shutdown(wait=False)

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
            bg_pool.submit(
                fetch_nvd_cves,
                request.vendor_name,
                primary_domain,
                request.nvd_query,
                request.nvd_product_tokens,
                _req_timeout(5.0),
            )
            if (include_nvd and bg_pool is not None)
            else None
        )
        dns_fut = (
            pool1.submit(inspect_dns_posture, primary_domain, _req_timeout(2.5), ssl_ctx, dns_status_box)
            if (include_deep and not is_local)
            else None
        )
        sub_budget = max(1.5, min(3.5, _remaining() * 0.4))
        sub_fut = (
            bg_pool.submit(
                discover_subdomains,
                primary_domain,
                sub_budget,
                ssl_ctx,
                status_out=sub_status_box,
            )
            if (include_deep and not is_local and bg_pool is not None)
            else None
        )

        alt_home = "" if is_local else alternate_host(homepage, primary_domain)
        alt_fut = None
        home_fut = next((f for f, (_, s) in url_futures.items() if s == "homepage"), None)
        if alt_home and home_fut is not None and not browser.fetch_restriction("", homepage):
            try:
                first_try = home_fut.result(timeout=min(2.5, max(0.5, _remaining() / 4)))
            except Exception:
                first_try = None
            if entry_failed(first_try):
                alt_fut = pool1.submit(fetch_url, alt_home, _req_timeout(), ssl_ctx, "homepage")
                url_futures.pop(home_fut)
                if first_try is not None:
                    documents.append(first_try)
                else:
                    documents.append(FetchedDocument(homepage, homepage, None, "timeout", classify_document(homepage), note="The page timed out.",
                                                     fetched_at_london=now_london_str(), discovery_source="homepage"))
        w1_wait = max(2.0, min(6.5 - (time.monotonic() - started if alt_home else 0), _remaining()))
        try:
            for fut in as_completed(url_futures, timeout=w1_wait):
                try:
                    doc = fut.result()
                    if (
                        doc.discovery_source == "subdomain_probe"
                        and (doc.http_status is None or doc.http_status == 404)
                        and not doc.platform_tag
                    ) or catch_all_redirect(doc, primary_domain):
                        continue
                    documents.append(doc)
                    if doc.discovery_source == "homepage":
                        _start_docs(doc)
                    if doc.final_url:
                        seen_urls.add(_canonical(doc.final_url))
                    _consider_render(doc)
                except Exception:
                    continue
        except TimeoutError:
            skipped_stages.append("Some first-round pages")

        if alt_fut is not None:
            try:
                alt_doc = alt_fut.result(timeout=max(0.5, min(timeout, _remaining() - 6)))
            except Exception:
                alt_doc = None
            if (alt_doc is None or alt_doc.outcome not in ("ok", "js_shell")) and home_fut is not None:
                try:
                    slow = home_fut.result(timeout=max(0.1, min(2.0, _remaining() - 6)))
                    documents[:] = [slow if d.discovery_source == "homepage" else d for d in documents]
                    seen_urls.add(_canonical(slow.final_url))
                    _consider_render(slow)
                except Exception:
                    pass
            if alt_doc is not None and alt_doc.outcome in ("ok", "js_shell"):
                documents[:] = [d for d in documents if d.discovery_source != "homepage" and not (d.discovery_source == "well_known" and d.outcome == "timeout")]
                alt_doc.requested_url = homepage
                documents.insert(0, alt_doc)
                seen_urls.add(_canonical(alt_doc.final_url))
                _consider_render(alt_doc)
                sitemap_fut = pool1.submit(discover_sitemap_urls, alt_home, primary_domain, _req_timeout(3.0), ssl_ctx, 40)
                wk = pool1.submit(fetch_url, f"{urllib.parse.urlparse(alt_home).scheme}://{urllib.parse.urlparse(alt_home).netloc}/.well-known/security.txt",
                                  _req_timeout(3.0), ssl_ctx, "well_known")
                try:
                    sitemap_hits = sitemap_fut.result(timeout=max(0.5, min(4.0, _remaining() - 6)))
                except Exception:
                    sitemap_hits = []
                    skipped_stages.append("Sitemap discovery")
                sitemap_fut = None
                try:
                    wk_doc = wk.result(timeout=0.5)
                    if wk_doc.outcome == "ok":
                        documents.append(wk_doc)
                except Exception:
                    pass

        if sitemap_fut is not None:
            try:
                sitemap_hits = sitemap_fut.result(timeout=max(0.3, min(2.0, _remaining())))
            except Exception:
                sitemap_hits = []
                skipped_stages.append("Sitemap discovery")

        if tls_fut is not None:
            try:
                tls_posture, tls_doc = tls_fut.result(timeout=max(0.3, min(2.0, _remaining())))
            except Exception:
                tls_posture, tls_doc = {}, None

        if dns_fut is not None:
            try:
                dns_posture, dns_doc = dns_fut.result(timeout=max(0.2, min(1.5, _remaining())))
                dns_lookup_state = str(dns_status_box.get("status") or ("ok" if dns_posture else "unavailable"))
            except Exception:
                dns_posture, dns_doc = {}, None
                dns_lookup_state = "unavailable"

        if sub_fut is not None:
            try:
                dns_subdomains = sub_fut.result(timeout=max(0.2, min(1.8, _remaining())))
                sub_result_meta = dict(sub_status_box)
                sub_fut = None
            except TimeoutError:
                pass  # keep running in parallel while the page crawl proceeds
            except Exception:
                dns_subdomains = []
                sub_result_meta = {"status": "unavailable", "source": "", "wildcard": False, "barred_cnames": {}}
                sub_fut = None

        if nvd_fut is not None:
            try:
                nvd_doc = nvd_fut.result(timeout=0.1)
                nvd_fut = None
            except TimeoutError:
                pass  # keep running in parallel and collect before finalising
            except Exception:
                nvd_doc = None
                nvd_fut = None
    finally:
        pool1.shutdown(wait=False, cancel_futures=True)

    def _settle(wait: float) -> list[FetchedDocument]:
        fresh = []
        end = time.monotonic() + wait
        for key, fut in list(renders.items()):
            try:
                new = fut.result(timeout=max(0.0, end - time.monotonic()))
            except TimeoutError:
                continue
            except Exception:
                del renders[key]
                continue
            del renders[key]
            for i, d in enumerate(documents):
                if _canonical(d.requested_url) == key:
                    documents[i] = new
            if new.outcome == "ok":
                seen_urls.add(_canonical(new.final_url))
                fresh.append(new)
        return fresh

    # --- Plan the crawl: one slot per core page first, then the best remaining candidates ---
    plan: dict[str, tuple[int, str, str, str]] = {}
    labels: dict[str, str] = {}
    origins: dict[str, str] = {}
    have: dict[str, int] = defaultdict(int)
    role_by_key: dict[str, str] = {}
    missed_guesses: dict[str, str] = {}
    home_doc = next((d for d in documents if d.discovery_source == "homepage"), None)
    if home_doc is not None and home_doc.outcome == "ok" and home_doc.extracted_text:
        home_head = home_doc.extracted_text[:3000]
        documents[:] = [
            d for d in documents
            if not (
                d.discovery_source == "subdomain_probe"
                and d.outcome == "ok"
                and not d.platform_tag
                and d.extracted_text[:3000] == home_head
            )
        ]
    site_domain = registrable_domain(home_doc.final_url) if home_doc and home_doc.final_url else primary_domain
    origin = f"{urllib.parse.urlparse(homepage).scheme}://{urllib.parse.urlparse(homepage).netloc}"
    if home_doc and home_doc.outcome == "ok":
        origin = f"{urllib.parse.urlparse(home_doc.final_url).scheme}://{urllib.parse.urlparse(home_doc.final_url).netloc}"
    def _closable(d: FetchedDocument) -> bool:
        # A portal mounted on a path of the main site must not close the whole site.
        p = urllib.parse.urlparse(d.final_url)
        return bool(d.terms_url) and (not p.path.strip("/") or p.netloc != urllib.parse.urlparse(origin).netloc)

    closed_hosts = {urllib.parse.urlparse(d.final_url).netloc for d in documents if _closable(d)}

    def _offer(u: str, score: int, role: str, src: str, label: str = "", came_from: str = "") -> None:
        if not u.startswith(("http://", "https://")) or score <= 0:
            return
        try:
            key = _canonical(u)
        except ValueError:
            return
        if label and len(label) > len(labels.get(key, "")) and len(label) <= 140:
            labels[key] = label
        if key in missed_guesses and src != "common_path" and missed_guesses[key] != u:
            del missed_guesses[key]
            seen_urls.discard(key)
            plan.pop(key, None)
        if key in seen_urls or urllib.parse.urlparse(u).netloc in closed_hosts:
            return
        if key not in plan or plan[key][0] < score:
            plan[key] = (score, role, crawl.clean_fetch_url(u), src)
            if came_from:
                origins[key] = came_from

    def _harvest(doc: FetchedDocument, later: bool) -> None:
        cat = doc.catalogue or {}
        for item in cat.get("documents", []):
            if item.get("access") == "public" and item.get("url", "").startswith(("http://", "https://")):
                _offer(item["url"], 99, "listed_file", "pdf_link", item["title"], doc.final_url)
        hub = doc.discovery_source != "homepage" and (bool(cat) or is_governance_hub(doc.final_url, doc.title))
        if browser.platform_restriction(doc.platform_tag, doc.final_url) and cat.get("source") == "embedded data":
            return  # the listing is complete; do not walk the platform further
        for href, anchor, in_nav in list(doc.discovered_links) + text_links(doc):
            if href.startswith(("mailto:", "tel:")):
                continue
            role, score = _plan_link(href, anchor, site_domain, in_nav, hub)
            if not score and site_domain != primary_domain:
                role, score = _plan_link(href, anchor, primary_domain, in_nav, hub)
            if score:
                src = "pdf_link" if href.lower().split("?")[0].endswith(".pdf") else (
                    "hub_link" if later and hub else ("nav/footer" if in_nav else "page_link"))
                _offer(href, score, role, src, anchor, doc.final_url)

    for d in documents:
        r, _ = crawl.classify(d.final_url or d.requested_url)
        if "Trust" in (d.platform_tag or "") or (d.catalogue or {}).get("documents"):
            r = "trust"
        if d.terms_url or d.unread_reason == browser.LOGIN_GATED_REASON:
            continue  # an unread centre leaves room for the supplier's own pages
        if r and d.discovery_source != "homepage" and d.outcome in ("ok", "js_shell", "blocked"):
            have[r] += 1

    if home_doc is not None and _canonical(home_doc.requested_url) in renders:
        _settle(min(browser.RENDER_CAP, max(1.0, _remaining() - 6)))
        home_doc = next((d for d in documents if d.discovery_source == "homepage"), home_doc)
    for d in documents:
        _harvest(d, False)
    barred_from_dns = dict(sub_result_meta.get("barred_cnames") or {})
    for host, plat in barred_from_dns.items():
        _CNAME_CACHE[host] = plat
    raw_tls_sans = [n for n in (tls_posture.get("san_names") or []) if not str(n).strip().startswith("*.")]
    tls_san_hosts = filter_high_signal_subdomains(raw_tls_sans, primary_domain)
    for host in dict.fromkeys((*dns_subdomains, *tls_san_hosts)):
        if host in barred_from_dns:
            _offer(f"https://{host}", 100, "trust", "subdomain_discovery")
        else:
            r, score = crawl.classify(f"https://{host}")
            _offer(f"https://{host}", score if score else 30, r or "other_host", "subdomain_discovery")
    for score, u in sitemap_hits:
        _offer(u, score - 2, crawl.classify(u)[0], "sitemap")
    # Documentation sites often keep the compliance page that the main site omits.
    _start_docs(home_doc)
    if docs_fut is not None:
        try:
            for score, u, r in docs_hits(docs_fut.result(timeout=max(0.5, min(2.0, _remaining() - 8)))):
                _offer(u, score, r, "sitemap")
            docs_fut = None
        except TimeoutError:
            pass  # picked up after the first wave
        except Exception:
            docs_fut = None
            skipped_stages.append("Documentation sitemap")
    if not is_local and len(request.extra_urls) < 4:
        strong = {v[1] for v in plan.values() if v[0] >= 60} | set(have)
        for r, paths in COMMON_PUBLIC_PATHS.items():
            if r in strong:
                continue
            for i, p in enumerate(paths if len(plan) < 6 or r in ("dpa", "subprocessors") else paths[:1]):
                _offer(f"{origin}{p}", 58 - i, r, "common_path")

    budget = max(0, max_pages - len(documents))
    guess_sources = ("common_path", "subdomain_discovery")

    def _accept(key: str, doc: FetchedDocument, probed: bool) -> bool:
        doc.link_title = labels.get(key, "")
        role = role_by_key.get(key, "")
        if crawl.is_signed(doc.requested_url) or crawl.is_signed(doc.final_url):
            fallback = origins.get(key, "")
            doc.final_url = crawl.stable_url(doc.final_url, fallback)
            doc.requested_url = crawl.stable_url(doc.requested_url, fallback)
            if fallback and doc.final_url == fallback:
                doc.pdf_metadata["listed_on"] = fallback
        if probed and doc.outcome in ("error", "timeout") and doc.discovery_source == "common_path":
            missed_guesses[key] = doc.requested_url
        if probed:
            if doc.outcome != "ok" and not ((doc.outcome == "js_shell" or doc.terms_url) and doc.platform_tag) and not (
                    doc.outcome == "js_shell" and role in crawl.CORE and doc.discovery_source == "common_path" and home_doc is not None and home_doc.outcome == "js_shell"):
                return False
            if home_doc is not None and doc.outcome == "ok" and doc.extracted_text[:3000] == home_doc.extracted_text[:3000]:
                return False
            if doc.outcome == "ok" and re.search(r"(?i)\b(?:404|not found|page (?:can't|cannot|doesn't)|suspended|sample page)\b", doc.title):
                return False
            if doc.discovery_source == "subdomain_discovery" and catch_all_redirect(doc, primary_domain):
                return False
            if doc.discovery_source == "subdomain_discovery" and doc.outcome == "ok" and not role_ok(doc):
                return False
            fresh_role = crawl.role_of(doc.title.split("|")[0].split(" - ")[0])[0]
            if doc.discovery_source == "common_path" and doc.outcome == "ok" and not doc.platform_tag and not fresh_role \
                    and not re.search(r"(?i)privacy|security|trust|legal|polic|process|terms|compliance", doc.title + " " + doc.extracted_text[:600]):
                return False
        if doc.is_pdf and role == "listed_file":
            doc.category = classify_document(doc.final_url, title=doc.link_title, text=doc.extracted_text, is_pdf=True)
        documents.append(doc)
        seen_urls.add(_canonical(doc.final_url or doc.requested_url))
        if role not in gone_roles and not doc.terms_url and (doc.outcome in ("ok", "js_shell", "blocked")):
            have["trust" if "Trust" in (doc.platform_tag or "") else role] += 1
            if role == "terms" and not crawl.terms_variant(doc.final_url) and any(crawl.terms_variant(h) for h, _, _ in doc.discovered_links):
                have["terms_hub"] = 1
        _consider_render(doc, role)
        if _closable(doc):
            closed_hosts.add(urllib.parse.urlparse(doc.final_url).netloc)
        return True

    gone_roles = {"", "other_host"}
    opened_files = [0]

    def _take(n: int, floor: int = 24) -> list[tuple[str, str, str]]:
        live = {k: v for k, v in plan.items() if k not in seen_urls and urllib.parse.urlparse(v[2]).netloc not in closed_hosts}
        # Speculative probes ride alongside and do not use a reserved slot.
        guesses = [(k, v) for k, v in live.items() if v[3] == "common_path"]
        real = {k: v for k, v in live.items() if v[3] != "common_path"}
        files = sorted(((k, v) for k, v in real.items() if v[1] == "listed_file"), key=lambda kv: kv[1][2])[:4]
        # Assurance files linked from the site get their own slots, so they are opened before being reported.
        extra = sorted(((k, v) for k, v in real.items() if v[3] == "pdf_link" and v[1] not in ("listed_file", "governance", "pdf") and v[0] >= 60
                        and _FILE_KINDS.search(crawl.words(urllib.parse.urlparse(v[2]).path.rsplit("/", 1)[-1] + " " + labels.get(k, "")))),
                       key=lambda kv: (-kv[1][0], kv[1][2]))[:max(0, 8 - opened_files[0])]
        opened_files[0] += len(extra)
        files += extra
        for k, _ in files:
            real.pop(k)
        real = {k: v for k, v in real.items() if v[1] != "listed_file"}
        chosen = crawl.select(real, max(0, n), dict(have), floor) + files + guesses[:8]
        out = []
        for k, (score, role, u, src) in chosen:
            seen_urls.add(k)
            role_by_key[k] = role
            out.append((k, u, src))
        return out

    def _run_wave(batch: list[tuple[str, str, str]], pool) -> dict:
        return {pool.submit(fetch_url, u, _req_timeout(3.0 if s in guess_sources else (max(timeout, 8.0) if s == "pdf_link" else timeout)), ssl_ctx, s): (k, u, s)
                for k, u, s in batch}

    def _collect(futs: dict, wait: float) -> list[FetchedDocument]:
        got: dict[str, FetchedDocument] = {}
        try:
            for fut in as_completed(futs, timeout=max(1.2, wait)):
                try:
                    got[futs[fut][0]] = fut.result()
                except Exception:
                    continue
        except TimeoutError:
            pass
        fresh = []
        for k, u, s in futs.values():
            if k in got:
                if _accept(k, got[k], s in guess_sources):
                    fresh.append(got[k])
            elif s not in guess_sources:
                documents.append(FetchedDocument(u, u, None, "skipped", classify_document(u), note="Not opened before time ran out.",
                                                 discovery_source=s, link_title=labels.get(k, ""), fetched_at_london=now_london_str()))
        return fresh

    first = _take(max(0, min(budget, max(8, budget - 8))))
    if budget and first and _remaining() > 1.5:
        pool2 = ThreadPoolExecutor(max_workers=14)
        try:
            futs = _run_wave(first, pool2)
            fresh = _collect(futs, _remaining() - 3.0)
        finally:
            pool2.shutdown(wait=False, cancel_futures=True)
        budget -= len(fresh)
        for d in fresh + _settle(0.0):
            _harvest(d, True)
        if docs_fut is not None:
            try:
                for score, u, r in docs_hits(docs_fut.result(timeout=0.5)):
                    _offer(u, score, r, "hub_link")
            except Exception:
                skipped_stages.append("Documentation sitemap")
        # Follow one more level when a hub or a core page has just appeared.
        nxt_all = [v for k, v in plan.items() if k not in seen_urls and v[3] in ("hub_link", "pdf_link", "page_link") and (v[0] >= 70)]
        if nxt_all and budget > 0 and _remaining() > 5:
            mid = _take(min(8, budget), 60)
            poolm = ThreadPoolExecutor(max_workers=12)
            try:
                futs = _run_wave(mid, poolm)
                fresh = _collect(futs, _remaining() - 2.0)
            finally:
                poolm.shutdown(wait=False, cancel_futures=True)
            budget -= sum(1 for d in fresh if d.discovery_source != "pdf_link")
            for d in fresh + _settle(0.0):
                _harvest(d, True)
    elif budget and first:
        skipped_stages.append("Page crawl")
        for k, u, s in first:
            if s not in guess_sources and role_by_key[k] in crawl.CORE:
                documents.append(FetchedDocument(u, u, None, "skipped", classify_document(u), note="Not opened before time ran out.", discovery_source=s))

    if sub_fut is not None:
        try:
            sub_wait = max(0.2, min(2.0, _remaining() - 1.0)) if _remaining() > 1.2 else 0.2
            dns_subdomains = sub_fut.result(timeout=sub_wait)
            sub_result_meta = dict(sub_status_box)
            barred_from_dns = dict(sub_result_meta.get("barred_cnames") or {})
            for host, plat in barred_from_dns.items():
                _CNAME_CACHE[host] = plat
            for host in dns_subdomains:
                if host in barred_from_dns:
                    _offer(f"https://{host}", 100, "trust", "subdomain_discovery")
                else:
                    r, score = crawl.classify(f"https://{host}")
                    _offer(f"https://{host}", score if score else 30, r or "other_host", "subdomain_discovery")
        except Exception:
            dns_subdomains = []
            sub_result_meta = {"status": "unavailable", "source": "", "wildcard": False, "barred_cnames": {}}
        sub_fut = None

    wave3_batch = _take(min(max(0, budget), 8), 30) if budget > 0 or any(v[3] == "pdf_link" and k not in seen_urls for k, v in plan.items()) else []
    wave3_urls = [(u, s) for _, u, s in wave3_batch]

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
    elif include_deep and not is_local:
        enrichment_unavailable = True

    ran3 = False
    if (wave3_urls or status_target_url or gh_targets or uk_ch_refs or uk_ico_regs) and _remaining() > 0.8:
        ran3 = True
        pool3 = ThreadPoolExecutor(max_workers=14)
        try:
            w3_futs = _run_wave(wave3_batch, pool3)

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

            late = _collect(w3_futs, max(1.2, min(_remaining(), 7.0)))
            for d in late:
                _harvest(d, True)
            tail = [(k, v) for k, v in plan.items() if k not in seen_urls and v[3] == "pdf_link" and v[0] >= 60
                    and urllib.parse.urlparse(v[2]).netloc not in closed_hosts]
            if tail and _remaining() > 2.5:
                batch = []
                for k, (score, role, u, src) in sorted(tail, key=lambda kv: -kv[1][0])[:4]:
                    seen_urls.add(k)
                    role_by_key[k] = role
                    batch.append((k, u, src))
                _collect(_run_wave(batch, pool3), max(1.2, _remaining()))

            if sp_fut is not None:
                try:
                    statuspage_info, statuspage_doc = sp_fut.result(timeout=max(0.2, min(1.5, _remaining())))
                except Exception:
                    statuspage_info, statuspage_doc = {}, None
                    enrichment_unavailable = True

            if gh_fut is not None:
                try:
                    github_sec_doc = gh_fut.result(timeout=max(0.2, min(1.5, _remaining())))
                except Exception:
                    github_sec_doc = None
                    enrichment_unavailable = True

            for cf in ch_futs:
                try:
                    ent, cdoc = cf.result(timeout=max(0.2, min(2.0, _remaining())))
                    if ent:
                        companies_house_entities.append(ent)
                    if cdoc is not None:
                        companies_house_docs.append(cdoc)
                except Exception:
                    enrichment_unavailable = True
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
                    enrichment_unavailable = True
                    continue
        finally:
            pool3.shutdown(wait=False, cancel_futures=True)

    if wave3_batch and not ran3:
        skipped_stages.append("Linked documents")
    if (status_target_url or gh_targets or uk_ch_refs or uk_ico_regs) and not ran3:
        enrichment_unavailable = True

    if nvd_fut is not None:
        try:
            nvd_doc = nvd_fut.result(timeout=max(0.2, min(2.0, _remaining())))
        except Exception:
            nvd_doc = None
        nvd_fut = None
    if bg_pool is not None:
        bg_pool.shutdown(wait=False, cancel_futures=True)

    _settle(max(0.5, _remaining() + 4.0))
    for key in renders:
        for d in documents:
            if _canonical(d.requested_url) == key and not d.unread_reason:
                d.unread_reason = "The page only loads with JavaScript and time ran out before rendering."
    render_pool.shutdown(wait=False, cancel_futures=True)
    # Label documents so discovery order, not response order, decides ties.
    documents.sort(key=lambda d: (d.discovery_source != "homepage",))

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
        if doc.pdf_metadata.get("listed_on"):
            slot = "listed:" + doc.link_title
        key = (_canonical(doc.final_url or doc.requested_url), slot)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = doc
            deduped.append(doc)
        elif doc.outcome == "ok" and existing.outcome != "ok":
            idx = deduped.index(existing)
            deduped[idx] = doc
            by_key[key] = doc

    # Combine direct DNS subdomains, verified site/sitemap hosts, and non-wildcard TLS certificate SANs.
    seen_link_hosts: list[str] = []
    for doc in deduped:
        for u in (doc.final_url, doc.requested_url):
            if u:
                h = (urllib.parse.urlparse(u).hostname or "").lower()
                if h and (doc.outcome == "ok" or doc.platform_tag or doc.terms_url) and not ssrf_block_reason(f"https://{h}", resolve=False):
                    seen_link_hosts.append(h)
    for _, u in sitemap_hits:
        try:
            h = (urllib.parse.urlparse(u).hostname or "").lower()
        except ValueError:
            continue
        if h and not ssrf_block_reason(f"https://{h}", resolve=False):
            seen_link_hosts.append(h)
    extra_seen_hosts = filter_high_signal_subdomains(seen_link_hosts, primary_domain)
    discovered_subdomains = filter_high_signal_subdomains(
        [*dns_subdomains, *tls_san_hosts, *extra_seen_hosts], primary_domain
    )
    sub_dns_st = str(sub_result_meta.get("status") or ("ok" if dns_subdomains else ""))
    sub_wildcard = bool(sub_result_meta.get("wildcard"))
    sub_sources: list[str] = []
    if sub_dns_st in ("ok", "none"):
        sub_sources.append("DNS")
    if any(h in discovered_subdomains and h not in dns_subdomains for h in tls_san_hosts):
        sub_sources.append("TLS certificate")
    if any(h in discovered_subdomains and h not in dns_subdomains and h not in tls_san_hosts for h in extra_seen_hosts):
        sub_sources.append("site links")
    subdomain_source = " + ".join(sub_sources)

    lookup_status: dict[str, dict[str, str]] = {}
    if include_deep and not is_local:
        if sub_dns_st in ("ok", "none"):
            if discovered_subdomains:
                lookup_status["subdomains"] = {
                    "status": "ok",
                    "source": subdomain_source or "DNS",
                    "detail": f"Checked via {subdomain_source or 'DNS'}; {len(discovered_subdomains)} subdomain(s) found",
                }
            elif sub_wildcard:
                lookup_status["subdomains"] = {
                    "status": "none",
                    "source": subdomain_source or "DNS",
                    "detail": "Checked via DNS (wildcard DNS detected); no distinct subdomains found",
                }
            else:
                lookup_status["subdomains"] = {
                    "status": "none",
                    "source": subdomain_source or "DNS",
                    "detail": "Checked via DNS; none found",
                }
        elif discovered_subdomains:
            lookup_status["subdomains"] = {
                "status": "unavailable",
                "source": subdomain_source,
                "detail": (
                    f"Subdomain DNS lookup unavailable, not checked; "
                    f"{len(discovered_subdomains)} host(s) seen via {subdomain_source or 'site'}"
                ),
            }
        else:
            lookup_status["subdomains"] = {
                "status": "unavailable",
                "source": "",
                "detail": "Subdomain DNS lookup unavailable, not checked",
            }
        if dns_posture and not dns_posture.get("partial"):
            lookup_status["dns"] = {
                "status": "ok",
                "source": "cloudflare-dns.com",
                "detail": "Checked via DNS-over-HTTPS",
            }
        elif dns_posture and dns_posture.get("partial"):
            lookup_status["dns"] = {
                "status": "unavailable",
                "source": "cloudflare-dns.com",
                "detail": "DNS posture partially unavailable (some record queries failed)",
            }
        elif dns_lookup_state == "none":
            lookup_status["dns"] = {
                "status": "none",
                "source": "cloudflare-dns.com",
                "detail": "Checked via DNS-over-HTTPS; no TXT, DMARC, CAA or MX records published",
            }
        else:
            lookup_status["dns"] = {
                "status": "unavailable",
                "source": "",
                "detail": "DNS posture lookup unavailable, not checked",
            }
        if enrichment_unavailable:
            lookup_status["enrichment"] = {
                "status": "unavailable",
                "source": "",
                "detail": "Optional registry and status lookups unavailable, not checked",
            }
    if include_nvd:
        if nvd_doc is not None and nvd_doc.outcome == "ok":
            lookup_status["nvd"] = {
                "status": "ok",
                "source": "nvd",
                "detail": "Checked via NVD CVE API v2.0",
            }
        else:
            lookup_status["nvd"] = {
                "status": "unavailable",
                "source": "",
                "detail": "NVD CVE lookup unavailable, not checked",
            }

    if signals_out is not None:
        signals_out["skipped_stages"] = skipped_stages
        signals_out["lookup_status"] = lookup_status
        signals_out["dns_posture"] = dns_posture
        signals_out["discovered_subdomains"] = discovered_subdomains
        signals_out["subdomain_source"] = subdomain_source
        signals_out["statuspage_info"] = statuspage_info
        signals_out["companies_house_entities"] = companies_house_entities
        signals_out["uk_ico_registrations"] = uk_ico_regs
        signals_out["named_subprocessors"] = extract_named_subprocessors(deduped)
        signals_out["policy_freshness"] = extract_policy_freshness(deduped)
        signals_out["bug_bounty_links"] = extract_bug_bounty_links(deduped)

    return deduped, tls_posture
