"""Polite public-evidence collector for SaaS & AI suppliers."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import gzip
from html.parser import HTMLParser
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo
import zlib

from .models import FetchedDocument, TriageRequest

LONDON_TZ = ZoneInfo("Europe/London")

USER_AGENT = (
    "SupplierRiskTriageKit/1.0 (+https://github.com/public-tprm/supplier-risk-triage-kit; "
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
    "terms", "status", "bcp", "resilience", "availability", "sla",
    "vulnerability", "bug-bounty", "bounty", "advisories", "advisory",
    "enterprise-privacy", "ai-security", "ai-privacy", "data-usage",
    "whitepaper", "certificate", "cert", "security-measures",
)

TRUST_HOST_PREFIXES = (
    "trust.", "security.", "privacy.", "status.", "legal.",
    "docs.", "help.", "support.", "platform.", "compliance.",
)

COMMON_PUBLIC_PATHS = (
    "/security",
    "/trust",
    "/privacy",
    "/legal/privacy-policy",
    "/legal/privacy",
    "/legal/dpa",
    "/dpa",
    "/subprocessors",
    "/legal/subprocessors",
    "/compliance",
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


def is_allowed_discovery_host(candidate_url: str, primary_domain: str) -> bool:
    parsed = urllib.parse.urlparse(candidate_url)
    if parsed.scheme not in {"http", "https"}:
        return False
    host = parsed.netloc.lower().split(":")[0]
    if not host:
        return False
    if host == primary_domain or host.endswith("." + primary_domain):
        return True
    # Allow well-known hosted trust/status/bounty portals explicitly linked by the vendor
    trusted_third_party_hosts = (
        "statuspage.io",
        "trust.vanta.com",
        "app.vanta.com",
        "safebase.io",
        "drata.com",
        "hackerone.com",
        "bugcrowd.com",
        "atlassian.com",
        "claude.com",
        "salesforce.com",
        "ctfassets.net",
        "amazonaws.com",
    )
    return any(host == h or host.endswith("." + h) for h in trusted_third_party_hosts)


class SimpleHTMLTextExtractor(HTMLParser):
    """Lightweight stdlib HTML-to-text & link extractor."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_depth = 0
        self._in_title = False
        self._in_a = False
        self._current_href = ""
        self._current_link_text: list[str] = []
        self.title_parts: list[str] = []
        self.meta_description = ""
        self.text_parts: list[str] = []
        self.links: list[tuple[str, str]] = []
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

        if tag == "title":
            self._in_title = False
        elif tag == "a" and self._in_a:
            label = " ".join("".join(self._current_link_text).split())
            self.links.append((self._current_href, label))
            self._in_a = False
            self._current_href = ""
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


def classify_document(url: str, title: str = "", text: str = "", is_pdf: bool = False) -> str:
    """Classify a public URL/document into one of the 7 TPRM categories."""
    low_url = url.lower()
    low_title = title.lower()
    combined = f"{low_url} {low_title}"

    if "services.nvd.nist.gov" in low_url or "/.well-known/security.txt" in low_url:
        return "Vulnerability & Advisories"
    if any(k in combined for k in ("bug-bounty", "bugbounty", "hackerone", "bugcrowd", "vulnerability", "advisories", "advisory", "cve", "security.txt")):
        return "Vulnerability & Advisories"
    if any(k in combined for k in ("subprocessor", "sub-processor")):
        return "Subprocessors"
    if any(k in combined for k in ("status.", "/status", "statuspage", "uptime", "bcp", "disaster-recovery", "business-continuity", "availability")):
        return "Resilience & Status"
    if any(k in combined for k in ("iso-27001", "iso27001", "iso-27701", "iso-22301", "iso-42001", "soc2", "soc-2", "certificate", "compliance", "attestation")) or (is_pdf and any(k in combined for k in ("iso", "soc", "cert", "audit"))):
        return "Certifications & ISO"
    if any(k in combined for k in ("enterprise-privacy", "ai-security", "ai-privacy", "notion-ai", "claude", "data-usage", "model-training", "zero-data-retention", "/ai")):
        return "AI Governance"
    if any(k in combined for k in ("privacy", "dpa", "data-processing", "gdpr", "terms", "legal")):
        return "Privacy & DPA"
    if any(k in combined for k in ("trust", "security", "whitepaper")):
        return "Trust & Security"

    # Fall back to light text inspection for ambiguous homepage/PDFs
    sample = text[:2000].lower()
    if "data processing addendum" in sample or "privacy policy" in sample:
        return "Privacy & DPA"
    if "subprocessor" in sample or "sub-processor" in sample:
        return "Subprocessors"
    return "Trust & Security"


def inspect_pdf_bytes(data: bytes, url: str) -> tuple[dict[str, object], str]:
    """Extract lightweight metadata from raw PDF bytes without heavy dependencies."""
    is_valid_pdf = data.startswith(b"%PDF-")
    version = ""
    if is_valid_pdf:
        first_line = data[:20].decode("latin-1", errors="ignore")
        m = re.match(r"%PDF-([0-9.]+)", first_line)
        if m:
            version = m.group(1)

    latin = data[:200_000].decode("latin-1", errors="ignore")
    meta: dict[str, object] = {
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

    # Only expose clean PDF metadata summary text (no binary garbage)
    filename = urllib.parse.urlparse(url).path.rsplit("/", 1)[-1] or "document.pdf"
    parts = [f"Public PDF document: {filename} ({len(data):,} bytes, PDF {meta['pdf_version']})."]
    if meta.get("title"):
        parts.append(f"PDF Title: {meta['title']}.")
    if meta.get("subject"):
        parts.append(f"PDF Subject: {meta['subject']}.")
    return meta, " ".join(parts)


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

    # Empty or tiny SPA shell (common on Vanta / SafeBase / Drata trust centres)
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


def fetch_url(url: str, timeout: float = 12.0, ssl_context: ssl.SSLContext | None = None) -> FetchedDocument:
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
                    )
                title = str(pdf_meta.get("title") or urllib.parse.urlparse(final_url).path.rsplit("/", 1)[-1])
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
                    note=f"Public PDF fetched ({len(raw_bytes):,} bytes).",
                    fetched_at_london=fetched_at,
                    is_pdf=True,
                    pdf_metadata=pdf_meta,
                    raw_bytes=raw_bytes,
                )

            body_text = _decode_body(raw_bytes, content_encoding, content_type)

            # Plain text (e.g. /.well-known/security.txt)
            if "text/plain" in content_type.lower() or final_url.lower().endswith("security.txt"):
                # Verify security.txt is actually text/RFC 9116 rather than a soft-404 HTML page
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
                    raw_bytes=raw_bytes,
                )

            # JSON (e.g. statuspage API or NVD)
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

            outcome, note = detect_bot_or_js_shell(body_text, title, text, parser.script_count)
            category = classify_document(final_url, title=title, text=text)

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
                note=note or ("Fetched cleanly." if outcome == "ok" else note),
                fetched_at_london=fetched_at,
                discovered_links=parser.links if outcome == "ok" else [],
            )

    except urllib.error.HTTPError as exc:
        code = exc.code
        final_url = exc.geturl() or url
        outcome = "blocked" if code in (401, 403, 429) else "http_error"
        note = (
            f"HTTP {code} ({exc.reason}); access blocked or rate-limited."
            if outcome == "blocked"
            else f"HTTP {code} ({exc.reason})."
        )
        return FetchedDocument(
            requested_url=url,
            final_url=final_url,
            http_status=code,
            outcome=outcome,
            category=classify_document(final_url),
            note=note,
            fetched_at_london=fetched_at,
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
        )


def _score_discovered_link(url: str, anchor: str, primary_domain: str) -> int:
    if not is_allowed_discovery_host(url, primary_domain):
        return 0
    low_url = url.lower()
    low_anchor = anchor.lower()
    # Skip assets/images/social/auth/login
    if re.search(r"\.(png|jpe?g|gif|webp|svg|ico|css|js|mp4|woff2?|zip)$", low_url.split("?")[0]):
        return 0
    if any(skip in low_url for skip in ("/login", "/signin", "/signup", "/blog/", "/careers", "/jobs", "/pricing", "twitter.com", "linkedin.com", "youtube.com", "facebook.com")):
        return 0

    score = 0
    if low_url.split("?")[0].endswith(".pdf"):
        if any(k in low_url or k in low_anchor for k in ("iso", "soc", "cert", "security", "dpa", "privacy", "whitepaper", "bcp", "compliance")):
            score += 9
        else:
            return 0
    for kw in DISCOVERY_KEYWORDS:
        if kw in low_url:
            score += 4
        if kw in low_anchor:
            score += 3
    host = urllib.parse.urlparse(url).netloc.lower()
    if any(host.startswith(p) for p in TRUST_HOST_PREFIXES):
        score += 3
    return score


def fetch_nvd_cves(
    vendor_name: str,
    primary_domain: str,
    nvd_query: str | None = None,
    product_tokens: list[str] | None = None,
    timeout: float = 12.0,
) -> FetchedDocument:
    """Query the public NVD CVE API v2.0 (unauthenticated) and filter strictly for product matches."""
    query = (nvd_query or vendor_name).strip()
    encoded = urllib.parse.quote_plus(query)
    api_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={encoded}&resultsPerPage=15"
    fetched_at = now_london_str()
    ctx = ssl.create_default_context()

    # Build strict match tokens to avoid unrelated CVE false positives (e.g. "linear algebra", "cursor")
    domain_stem = primary_domain.split(".")[0].lower()
    tokens = [t.lower() for t in (product_tokens or []) if t.strip()]
    if not tokens:
        tokens = [vendor_name.lower(), domain_stem]
        if primary_domain:
            tokens.append(primary_domain.lower())
    # Generic English words require domain or explicit SaaS context in CPE/description
    ambiguous_words = {"linear", "cursor", "loom", "slack", "notion", "figma"}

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

                # Inspect CPE criteria strings and reference URLs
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
                    # Direct vendor domain in reference URLs (e.g. security advisory on vendor domain)
                    if primary_domain.lower() in ref_blob:
                        is_match = True
                        break
                    # Require CPE vendor field match (cpe:2.3:<part>:<vendor>:<product>:...)
                    if re.search(rf"cpe:2\.3:[aoh]:{re.escape(tok)}:", cpe_blob):
                        if tok not in ambiguous_words or any(
                            hint in low_desc or hint in ref_blob
                            for hint in (primary_domain.lower(), f"{tok}.com", f"{tok}.app", f"{tok}.so", "workspace", "saas", "desktop", "client", "ai", "api", "sdk")
                        ):
                            is_match = True
                            break

                if not is_match:
                    continue

                # Extract CVSS base severity if present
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
        )


def collect_vendor_evidence(
    request: TriageRequest,
    max_pages: int = 20,
    timeout: float = 12.0,
    include_nvd: bool = True,
) -> list[FetchedDocument]:
    """Discover and fetch public TPRM & AI governance pages for a vendor."""
    homepage = request.vendor_url.rstrip("/")
    primary_domain = registrable_domain(homepage)
    ssl_ctx = ssl.create_default_context()

    seen_urls: set[str] = set()
    documents: list[FetchedDocument] = []

    def _canonical(u: str) -> str:
        parsed = urllib.parse.urlparse(u.strip())
        clean_path = parsed.path.rstrip("/") or ""
        q = f"?{parsed.query}" if parsed.query else ""
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{clean_path}{q}"

    def _enqueue(candidates: list[str], target: list[str]) -> None:
        for u in candidates:
            if not u or not u.startswith(("http://", "https://")):
                continue
            key = _canonical(u)
            if key not in seen_urls:
                seen_urls.add(key)
                target.append(u)

    # Wave 1: Homepage + explicit seed/extra URLs + security.txt + status subdomain
    wave1: list[str] = []
    _enqueue([homepage], wave1)
    _enqueue(request.extra_urls, wave1)
    if not is_ip_or_localhost(primary_domain):
        _enqueue(
            [
                f"https://{primary_domain}/.well-known/security.txt",
                f"https://status.{primary_domain}",
            ],
            wave1,
        )

    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = {pool.submit(fetch_url, u, timeout, ssl_ctx): u for u in wave1[:max_pages]}
        for fut in as_completed(futures):
            doc = fut.result()
            documents.append(doc)
            # Also record redirected final URL in seen_urls to prevent duplicate fetches
            if doc.final_url:
                seen_urls.add(_canonical(doc.final_url))

    # Discover high-value links (including public ISO/security PDFs) from Wave 1 pages
    scored_links: list[tuple[int, str]] = []
    for doc in documents:
        if not doc.discovered_links:
            continue
        for href, anchor in doc.discovered_links:
            score = _score_discovered_link(href, anchor, primary_domain)
            if score >= 4:
                scored_links.append((score, href))

    scored_links.sort(key=lambda pair: pair[0], reverse=True)

    # Wave 2: Top discovered links + compact fallback common paths (respecting max_pages budget)
    remaining = max(0, max_pages - len(documents))
    wave2: list[str] = []
    if remaining > 0:
        _enqueue([href for _, href in scored_links], wave2)
        # Only add common path probes if we didn't already receive rich explicit seed URLs
        if len(request.extra_urls) < 4 and not is_ip_or_localhost(primary_domain):
            common_candidates = [f"https://{primary_domain}{p}" for p in COMMON_PUBLIC_PATHS]
            common_candidates.insert(0, f"https://trust.{primary_domain}")
            _enqueue(common_candidates, wave2)
        wave2 = wave2[:remaining]

    if wave2:
        with ThreadPoolExecutor(max_workers=5) as pool:
            futures = {pool.submit(fetch_url, u, timeout, ssl_ctx): u for u in wave2}
            for fut in as_completed(futures):
                doc = fut.result()
                documents.append(doc)
                if doc.final_url:
                    seen_urls.add(_canonical(doc.final_url))

    # Optional Wave 3: Follow newly discovered public PDF certificate/whitepaper links (up to 3)
    pdf_candidates: list[str] = []
    for doc in documents:
        for href, anchor in doc.discovered_links:
            if href.lower().split("?")[0].endswith(".pdf"):
                if _score_discovered_link(href, anchor, primary_domain) >= 8:
                    _enqueue([href], pdf_candidates)
    if pdf_candidates:
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = {pool.submit(fetch_url, u, timeout, ssl_ctx): u for u in pdf_candidates[:3]}
            for fut in as_completed(futures):
                documents.append(fut.result())

    # Live NVD CVE lookup for Check C09
    if include_nvd:
        nvd_doc = fetch_nvd_cves(
            vendor_name=request.vendor_name,
            primary_domain=primary_domain,
            nvd_query=request.nvd_query,
            product_tokens=request.nvd_product_tokens,
            timeout=timeout,
        )
        documents.append(nvd_doc)

    # Deduplicate by canonical final_url while keeping the richest outcome
    deduped: list[FetchedDocument] = []
    by_final: dict[str, FetchedDocument] = {}
    for doc in documents:
        key = _canonical(doc.final_url or doc.requested_url)
        existing = by_final.get(key)
        if existing is None:
            by_final[key] = doc
            deduped.append(doc)
        elif doc.outcome == "ok" and existing.outcome != "ok":
            idx = deduped.index(existing)
            deduped[idx] = doc
            by_final[key] = doc

    return deduped
