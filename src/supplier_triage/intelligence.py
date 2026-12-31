"""Fast, free, public, cited, time-budgeted v3 threat-intelligence signals (stdlib only).

All outbound HTTP requests enforce the SSRF guard from ``collector.py`` (including on
redirects and POST requests). Every signal cites an exact public URL, distinguishes
verified public evidence from unverified or missing coverage, and defaults to
``score_mode = "unscored_by_default"`` so findings inform analyst review rather than
fabricating arbitrary numeric scores.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import gzip
from html import unescape
import json
from pathlib import Path
import re
import ssl
import statistics
import tempfile
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zlib

from .collector import (
    USER_AGENT,
    _PublicOnlyRedirectHandler,
    extract_uk_ico_registrations,
    inspect_tls_posture,
    is_ip_or_localhost,
    registrable_domain,
    ssrf_block_reason,
)
from .discovery import DOH_ENDPOINT, GITHUB_NON_ORG_PATHS, extract_github_targets


# ---------------------------------------------------------------------------
# Public source endpoints & constants
# ---------------------------------------------------------------------------

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_ICS_FEED_URL = "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml"
CISA_ICS_ARCHIVE_URL = "https://www.cisa.gov/news-events/cybersecurity-advisories?f%5B0%5D=advisory_type%3A95"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_WEB_BASE_URL = "https://osv.dev/list"
GH_API_BASE_URL = "https://api.github.com"
HIBP_CATALOGUE_URL = "https://haveibeenpwned.com/api/v3/breaches"
HIBP_PROVIDER_URL = "https://haveibeenpwned.com/"
HIBP_LICENCE_URL = "https://creativecommons.org/licenses/by/4.0/"
EDPB_RSS_URL = "https://www.edpb.europa.eu/feed/news_en"
UK_ICO_ENFORCEMENT_URL = "https://ico.org.uk/action-weve-taken/enforcement/"
UK_ICO_REGISTER_SEARCH_URL = "https://ico.org.uk/ESDWebPages/Search"

SIGNAL_IDS: tuple[str, ...] = (
    "kev_exposure",
    "osv_advisories",
    "security_txt",
    "lookalike_domains",
    "email_security",
    "tls_hygiene",
    "status_incidents",
    "ics_advisories",
    "hibp_breaches",
    "regulatory_actions",
)

VALID_SIGNAL_STATUSES: frozenset[str] = frozenset({"clear", "info", "watch", "alert", "ask_vendor"})
VALID_CONFIDENCES: frozenset[str] = frozenset({"high", "medium", "low"})

FEED_CACHE_TTL_SECONDS = 6 * 3600  # 6 hours
MAX_LOOKALIKE_CANDIDATES = 15
LOOKALIKE_MAX_BUDGET_SECONDS = 2.8

_LEGAL_SUFFIX_RE = re.compile(
    r"\b(?:inc\.?|incorporated|corp\.?|corporation|ltd\.?|limited|llc|llp|plc|gmbh|ag|s\.?a\.?|b\.?v\.?|"
    r"pty|co\.?|company|technologies|technology|systems|software|labs|group|holdings|solutions)\b",
    re.IGNORECASE,
)

# One matching rule for every supplier: exact names match; looser matches depend on shape, never on a list of names.
_MIN_NAME_LEN = 4

_OT_ICS_CONTEXT_RE = re.compile(
    r"\b(?:scada|plc|dcs|modbus|dnp3|opc[\s-]?ua|iec\s*62443|industrial\s+control|"
    r"operational\s+technology|ot\s+security|ics[\s-]?cert|substation|rtu|hmi)\b",
    re.IGNORECASE,
)

_REGULATORY_ACTION_RE = re.compile(
    r"\b(?:fine|fined|fines|sanction|sanctions|reprimand|enforcement|binding\s+decision|"
    r"penalty|penalties|infringement|administrative\s+fine|ban|order|breach\s+decision)\b",
    re.IGNORECASE,
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_FEED_CACHE_LOCK = threading.Lock()
_FEED_CACHE: dict[str, tuple[float, Any]] = {}
_CACHE_DIR = Path(tempfile.gettempdir()) / "supplier_triage_intel_cache"

_REAL_URLOPEN = urllib.request.urlopen


# ---------------------------------------------------------------------------
# Core helpers: timestamps, caching, SSRF-guarded HTTP & DoH
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clear_feed_caches(*, clear_disk: bool = False) -> None:
    """Clear in-memory (and optionally temp-file) caches for shared public feeds."""
    with _FEED_CACHE_LOCK:
        _FEED_CACHE.clear()
    if clear_disk:
        try:
            if _CACHE_DIR.exists():
                for child in _CACHE_DIR.glob("*.json"):
                    child.unlink(missing_ok=True)
        except OSError:
            pass


def _read_cached_feed(key: str, ttl: float = FEED_CACHE_TTL_SECONDS) -> Any | None:
    now = time.time()
    with _FEED_CACHE_LOCK:
        hit = _FEED_CACHE.get(key)
        if hit is not None and (now - hit[0]) < ttl:
            return hit[1]
    path = _CACHE_DIR / f"{key}.json"
    try:
        if path.exists():
            age = now - path.stat().st_mtime
            if age < ttl:
                data = json.loads(path.read_text(encoding="utf-8"))
                with _FEED_CACHE_LOCK:
                    _FEED_CACHE[key] = (path.stat().st_mtime, data)
                return data
    except Exception:
        pass
    return None


def _write_cached_feed(key: str, payload: Any) -> None:
    now = time.time()
    with _FEED_CACHE_LOCK:
        _FEED_CACHE[key] = (now, payload)
    try:
        _CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tmp_path = _CACHE_DIR / f"{key}.{threading.get_ident()}.tmp"
        final_path = _CACHE_DIR / f"{key}.json"
        tmp_path.write_text(json.dumps(payload), encoding="utf-8")
        tmp_path.replace(final_path)
    except Exception:
        # Read-only or ephemeral environments degrade cleanly to memory-only caching.
        pass


def _decompress_body(raw: bytes, encoding: str, max_out_bytes: int) -> bytes:
    enc = (encoding or "").lower()
    if not raw:
        return raw
    try:
        if "gzip" in enc:
            return gzip.decompress(raw)[:max_out_bytes]
        if "deflate" in enc:
            return zlib.decompress(raw)[:max_out_bytes]
    except (OSError, zlib.error):
        return raw[:max_out_bytes]
    return raw[:max_out_bytes]


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = 3.0,
    max_bytes: int = 1_000_000,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[int | None, bytes, str, dict[str, str]]:
    """SSRF-guarded stdlib HTTP request returning (status, body, final_url, headers)."""
    if ssrf_block_reason(url):
        return None, b"", url, {}

    req_headers: dict[str, str] = {"User-Agent": USER_AGENT}
    if method.upper() == "GET":
        req_headers["Accept-Encoding"] = "gzip, deflate"
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, headers=req_headers, data=data, method=method.upper())
    ctx = ssl_ctx or ssl.create_default_context()
    try:
        if urllib.request.urlopen is _REAL_URLOPEN:
            opener = urllib.request.build_opener(
                _PublicOnlyRedirectHandler(),
                urllib.request.HTTPSHandler(context=ctx),
            )
            opened = opener.open(req, timeout=timeout)
        else:
            opened = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        with opened as resp:
            status = getattr(resp, "status", 200)
            final_url = resp.geturl() or url
            if ssrf_block_reason(final_url):
                return None, b"", url, {}
            resp_headers = {k.lower(): v for k, v in resp.headers.items()} if resp.headers else {}
            raw = resp.read(max_bytes)
            body = _decompress_body(raw, resp_headers.get("content-encoding", ""), max_bytes * 4)
            return status, body, final_url, resp_headers
    except urllib.error.HTTPError as exc:
        err_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, b"", getattr(exc, "url", None) or url, err_headers
    except Exception:
        return None, b"", url, {}


def _doh_query_json(
    name: str,
    rrtype: str,
    timeout: float,
    *,
    dnssec_ok: bool = False,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[dict[str, Any] | None, str]:
    """Query Cloudflare DNS-over-HTTPS returning (payload_dict_or_None, exact_url)."""
    params = f"name={urllib.parse.quote(name)}&type={urllib.parse.quote(rrtype)}"
    if dnssec_ok:
        params += "&do=1"
    url = f"{DOH_ENDPOINT}?{params}"
    status, body, _, _ = _http_request(
        url,
        headers={"Accept": "application/dns-json"},
        timeout=timeout,
        max_bytes=128_000,
        ssl_ctx=ssl_ctx,
    )
    if status != 200 or not body:
        return None, url
    try:
        payload = json.loads(body.decode("utf-8", errors="replace"))
        if isinstance(payload, dict):
            return payload, url
    except Exception:
        pass
    return None, url


def _extract_doh_answers(payload: dict[str, Any] | None, *, strip_txt_quotes: bool = True) -> list[str]:
    if not isinstance(payload, dict):
        return []
    answers = payload.get("Answer") or []
    out: list[str] = []
    for ans in answers:
        if not isinstance(ans, dict):
            continue
        data = str(ans.get("data", "")).strip()
        if not data:
            continue
        if strip_txt_quotes:
            data = re.sub(r'"\s+"', "", data).strip('"')
        out.append(data)
    return out


def _make_signal(
    signal_id: str,
    label: str,
    status: str,
    summary: str,
    url: str,
    checked_at: str,
    confidence: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    if signal_id not in SIGNAL_IDS:
        raise ValueError(f"Unknown signal id: {signal_id}")
    if status not in VALID_SIGNAL_STATUSES:
        raise ValueError(f"Invalid signal status: {status}")
    if confidence not in VALID_CONFIDENCES:
        raise ValueError(f"Invalid confidence: {confidence}")
    return {
        "id": signal_id,
        "label": label,
        "status": status,
        "summary": summary,
        "url": url,
        "checked_at": checked_at,
        "confidence": confidence,
        "details": details,
    }


def _doc_get(doc: Any, key: str, default: Any = "") -> Any:
    if isinstance(doc, dict):
        return doc.get(key, default)
    return getattr(doc, key, default)


def _normalise_entity_name(text: str) -> str:
    cleaned = _LEGAL_SUFFIX_RE.sub(" ", text or "")
    cleaned = re.sub(r"[^a-z0-9]+", " ", cleaned.lower()).strip()
    return cleaned


def _strict_name(text: str) -> str:
    relaxed = re.compile(r"\b(?:technologies|technology|systems|software|labs|group|holdings|solutions)\b", re.IGNORECASE)
    words = sorted(w.lower() for w in relaxed.findall(text or ""))
    return " ".join([_normalise_entity_name(text), *words])


def _vendor_match_tokens(vendor_name: str, primary_domain: str) -> tuple[str, str, set[str]]:
    """Return (normalised_vendor_name, domain_stem, strong_tokens)."""
    norm_name = _normalise_entity_name(vendor_name)
    stem = primary_domain.split(".")[0].lower() if primary_domain else ""
    strong: set[str] = set()
    if len(norm_name) >= _MIN_NAME_LEN:
        strong.add(norm_name)
    if len(stem) >= _MIN_NAME_LEN:
        strong.add(stem)
    return norm_name, stem, strong


def _extract_cves_from_documents(documents: list[Any] | None) -> set[str]:
    """Collect explicit CVE IDs from product-matched NVD or vendor advisory documents."""
    found: set[str] = set()
    if not documents:
        return found
    for doc in documents:
        meta = _doc_get(doc, "pdf_metadata", {}) or {}
        if isinstance(meta, dict):
            for entry in meta.get("matched_cves") or []:
                if isinstance(entry, dict) and entry.get("id"):
                    found.add(str(entry["id"]).upper())
        # Also pull CVE IDs from vendor-hosted advisory pages (excluding generic NVD raw dumps)
        disc_src = str(_doc_get(doc, "discovery_source", ""))
        cat = str(_doc_get(doc, "category", ""))
        if disc_src != "nvd_api" and cat == "Vulnerability & Advisories":
            txt = str(_doc_get(doc, "extracted_text", ""))
            for m in _CVE_RE.findall(txt):
                found.add(m.upper())
    return found


def _strip_html(html_text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", html_text or "")
    return " ".join(unescape(text).split())


def _normalise_target_domain(vendor_url: str) -> tuple[str, str, bool]:
    """Return (origin_url, primary_domain, is_blocked_or_invalid)."""
    raw = (vendor_url or "").strip()
    if not raw:
        return "", "", True
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        raw = f"https://{raw}"
    if ssrf_block_reason(raw, resolve=False):
        return raw, "", True
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").strip(".").lower()
    if not host or "." not in host or is_ip_or_localhost(host):
        return raw, "", True
    domain = registrable_domain(raw)
    origin = f"{parsed.scheme.lower()}://{parsed.netloc}"
    return origin, domain, False


# ---------------------------------------------------------------------------
# 1. CISA KEV Exposure
# ---------------------------------------------------------------------------


def _load_kev_catalogue(timeout: float, ssl_ctx: ssl.SSLContext | None = None) -> dict[str, Any] | None:
    cached = _read_cached_feed("cisa_kev")
    if isinstance(cached, dict) and isinstance(cached.get("vulnerabilities"), list):
        return cached
    status, body, _, _ = _http_request(
        CISA_KEV_URL,
        headers={"Accept": "application/json"},
        timeout=timeout,
        max_bytes=6 * 1024 * 1024,
        ssl_ctx=ssl_ctx,
    )
    if status != 200 or not body:
        return None
    try:
        payload = json.loads(body.decode("utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        return None
    compact = {
        "catalogVersion": str(payload.get("catalogVersion", "")),
        "dateReleased": str(payload.get("dateReleased", "")),
        "count": len(payload["vulnerabilities"]),
        "vulnerabilities": [
            {
                "cveID": str(v.get("cveID", "")),
                "vendorProject": str(v.get("vendorProject", "")),
                "product": str(v.get("product", "")),
                "vulnerabilityName": str(v.get("vulnerabilityName", "")),
                "dateAdded": str(v.get("dateAdded", "")),
                "dueDate": str(v.get("dueDate", "")),
                "knownRansomwareCampaignUse": str(v.get("knownRansomwareCampaignUse", "Unknown")),
                "notes": str(v.get("notes", ""))[:400],
            }
            for v in payload["vulnerabilities"]
            if isinstance(v, dict) and v.get("cveID")
        ],
    }
    _write_cached_feed("cisa_kev", compact)
    return compact


def match_kev_catalogue(
    catalogue: dict[str, Any],
    vendor_name: str,
    primary_domain: str,
    *,
    cve_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Join a CISA KEV catalogue against vendor tokens, domain references, or explicit CVE IDs."""
    vulns = catalogue.get("vulnerabilities") or []
    norm_vendor, stem, strong_tokens = _vendor_match_tokens(vendor_name, primary_domain)
    explicit_cves = {c.upper() for c in (cve_ids or set())}
    dom_low = (primary_domain or "").lower()
    dom_re = re.compile(rf"(?:https?://|[/@.\s]){re.escape(dom_low)}(?:[/\s;?\"')&]|$)", re.IGNORECASE) if dom_low else None

    matches: list[dict[str, Any]] = []
    seen_cves: set[str] = set()

    for entry in vulns:
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("cveID", "")).upper()
        if not cve_id or cve_id in seen_cves:
            continue
        vp_raw = str(entry.get("vendorProject", ""))
        prod_raw = str(entry.get("product", ""))
        notes_raw = str(entry.get("notes", ""))
        vp_norm = _normalise_entity_name(vp_raw)
        prod_norm = _normalise_entity_name(prod_raw)

        reason = ""
        if cve_id in explicit_cves:
            reason = "documented_cve_match"
        elif dom_re and dom_re.search(notes_raw):
            reason = "advisory_domain_match"
        elif norm_vendor and len(norm_vendor) >= 3 and vp_norm == norm_vendor:
            # "Foo Systems" and "Foo" may be different companies, so that match carries lower confidence.
            reason = "vendor_project_exact" if _strict_name(vp_raw) == _strict_name(vendor_name) else "vendor_project_token"
        elif strong_tokens:
            for tok in strong_tokens:
                tok_re = re.compile(rf"\b{re.escape(tok)}\b")
                if vp_norm == tok:
                    reason = "vendor_project_exact"
                    break
                # One word inside a different company's longer name is not enough.
                if " " in tok and tok_re.search(vp_norm):
                    reason = "vendor_project_token"
                    break
                if len(tok) >= 5 and prod_norm == tok:
                    reason = "product_exact"
                    break

        if reason:
            seen_cves.add(cve_id)
            matches.append(
                {
                    "cve_id": cve_id,
                    "vendor_project": vp_raw,
                    "product": prod_raw,
                    "vulnerability_name": str(entry.get("vulnerabilityName", ""))[:160],
                    "date_added": str(entry.get("dateAdded", "")),
                    "due_date": str(entry.get("dueDate", "")),
                    "known_ransomware_campaign_use": str(entry.get("knownRansomwareCampaignUse", "Unknown")),
                    "match_reason": reason,
                    "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                }
            )

    matches.sort(key=lambda m: m.get("date_added", ""), reverse=True)
    return matches


def _check_kev_exposure(
    vendor_name: str,
    primary_domain: str,
    documents: list[Any] | None,
    timeout: float,
    ssl_ctx: ssl.SSLContext | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    checked_at = _utc_now_iso()
    catalogue = _load_kev_catalogue(timeout=timeout, ssl_ctx=ssl_ctx)
    if catalogue is None:
        return _make_signal(
            "kev_exposure",
            "CISA KEV Exposure",
            "ask_vendor",
            "CISA Known Exploited Vulnerabilities (KEV) catalogue could not be retrieved; confirm whether any supplier products have active KEV entries.",
            CISA_KEV_URL,
            checked_at,
            "low",
            {"reason": "feed_unavailable", "match_count": 0, "matches": []},
        )

    explicit_cves = _extract_cves_from_documents(documents)
    matches = match_kev_catalogue(catalogue, vendor_name, primary_domain, cve_ids=explicit_cves)
    total_count = int(catalogue.get("count", len(catalogue.get("vulnerabilities") or [])))
    ransomware_count = sum(
        1 for m in matches if str(m.get("known_ransomware_campaign_use", "")).lower() == "known"
    )

    ref_now = now or datetime.now(timezone.utc)
    recent_cutoff = (ref_now - timedelta(days=365)).date().isoformat()
    recent_count = sum(1 for m in matches if m.get("date_added", "") >= recent_cutoff)

    details = {
        "catalogue_version": catalogue.get("catalogVersion", ""),
        "date_released": catalogue.get("dateReleased", ""),
        "catalogue_count": total_count,
        "match_count": len(matches),
        "recent_12m_count": recent_count,
        "ransomware_linked_count": ransomware_count,
        "matches": matches[:8],
    }

    if not matches:
        return _make_signal(
            "kev_exposure",
            "CISA KEV Exposure",
            "clear",
            f"No vendor/product or documented-CVE matches found across {total_count:,} entries in the CISA KEV catalogue (name matching cannot prove absence of undisclosed vulnerabilities).",
            CISA_KEV_URL,
            checked_at,
            "medium",
            details,
        )

    has_strong_match = any(
        m["match_reason"] in ("documented_cve_match", "advisory_domain_match", "vendor_project_exact")
        for m in matches
    )
    confidence = "high" if has_strong_match else "medium"
    is_alert = ransomware_count > 0 or recent_count > 0 or any(
        m["match_reason"] == "documented_cve_match" for m in matches
    )
    status = "alert" if is_alert else "watch"
    sample_ids = ", ".join(m["cve_id"] for m in matches[:3])
    rw_note = f" ({ransomware_count} linked to known ransomware campaigns)" if ransomware_count else ""
    summary = (
        f"{len(matches)} CISA KEV entry/entries matched ({sample_ids}){rw_note}; "
        "confirm whether affected products or versions are in scope and patched."
    )
    cite_url = matches[0]["nvd_url"] if len(matches) == 1 else CISA_KEV_URL
    return _make_signal(
        "kev_exposure",
        "CISA KEV Exposure",
        status,
        summary,
        cite_url,
        checked_at,
        confidence,
        details,
    )


# ---------------------------------------------------------------------------
# 2. OSV.dev & GitHub Security Advisories
# ---------------------------------------------------------------------------


def _org_belongs_to_vendor(org: str, vendor_name: str, primary_domain: str) -> bool:
    org_clean = re.sub(r"[^a-z0-9]", "", org.lower())
    if not org_clean or len(org_clean) < 2:
        return False
    stem = re.sub(r"[^a-z0-9]", "", primary_domain.split(".")[0].lower()) if primary_domain else ""
    dom_compact = re.sub(r"[^a-z0-9]", "", primary_domain.lower()) if primary_domain else ""
    vendor_compact = re.sub(r"[^a-z0-9]", "", _normalise_entity_name(vendor_name))
    candidates = {c for c in (stem, dom_compact, vendor_compact) if len(c) >= 3}
    for cand in candidates:
        if org_clean == cand or org_clean.startswith(cand) or cand.startswith(org_clean):
            if min(len(org_clean), len(cand)) >= 3:
                return True
    return False


def extract_package_and_repo_targets(
    vendor_name: str,
    primary_domain: str,
    documents: list[Any] | None = None,
    homepage_html: str = "",
) -> tuple[list[tuple[str, str | None]], list[tuple[str, str]]]:
    """Extract vendor-owned GitHub (org, repo) pairs and (ecosystem, package) pairs."""
    repos: list[tuple[str, str | None]] = []
    seen_repos: set[tuple[str, str | None]] = set()
    packages: list[tuple[str, str]] = []
    seen_pkgs: set[tuple[str, str]] = set()

    gh_re = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)(?:/([A-Za-z0-9_.-]+))?", re.IGNORECASE)
    npm_re = re.compile(r"https?://(?:www\.)?npmjs\.com/package/((?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+)", re.IGNORECASE)
    pypi_re = re.compile(r"https?://(?:www\.)?pypi\.org/project/([a-z0-9_.-]+)", re.IGNORECASE)

    def _add_gh(org: str, repo: str | None) -> None:
        org_l = org.lower()
        if org_l in GITHUB_NON_ORG_PATHS or len(org_l) < 2:
            return
        if not _org_belongs_to_vendor(org, vendor_name, primary_domain):
            return
        if repo and repo.lower() in (
            "issues", "pulls", "discussions", "security", "sponsors", "releases", "stargazers", "blob", "tree",
        ):
            repo = None
        if repo:
            repo = repo.removesuffix(".git")
        key = (org, repo)
        if key not in seen_repos:
            seen_repos.add(key)
            repos.append(key)

    def _add_pkg(eco: str, pkg: str) -> None:
        clean = pkg.strip("/").lower()
        if not clean:
            return
        key = (eco, clean)
        if key not in seen_pkgs:
            seen_pkgs.add(key)
            packages.append(key)

    if documents:
        # Reuse existing discovery helper for FetchedDocument objects
        fd_docs = [d for d in documents if hasattr(d, "discovered_links") and hasattr(d, "usable_for_evidence")]
        if fd_docs:
            for org, repo in extract_github_targets(fd_docs):
                _add_gh(org, repo)
        for doc in documents:
            links = _doc_get(doc, "discovered_links", []) or []
            for item in links:
                href = item[0] if isinstance(item, (tuple, list)) and item else str(item)
                m = gh_re.match(href.strip())
                if m:
                    _add_gh(m.group(1), m.group(2))
                for pm in npm_re.finditer(href):
                    _add_pkg("npm", pm.group(1))
                for ym in pypi_re.finditer(href):
                    _add_pkg("PyPI", ym.group(1))
            text = str(_doc_get(doc, "extracted_text", ""))
            for m in gh_re.finditer(text):
                _add_gh(m.group(1), m.group(2))
            for pm in npm_re.finditer(text):
                _add_pkg("npm", pm.group(1))
            for ym in pypi_re.finditer(text):
                _add_pkg("PyPI", ym.group(1))

    if homepage_html:
        for m in gh_re.finditer(homepage_html):
            _add_gh(m.group(1), m.group(2))
        for pm in npm_re.finditer(homepage_html):
            _add_pkg("npm", pm.group(1))
        for ym in pypi_re.finditer(homepage_html):
            _add_pkg("PyPI", ym.group(1))

    # Prefer (org, repo) pairs over bare (org, None)
    repos.sort(key=lambda pair: (0 if pair[1] else 1, pair[0].lower(), (pair[1] or "").lower()))
    return repos[:4], packages[:4]


def _check_osv_advisories(
    vendor_name: str,
    primary_domain: str,
    documents: list[Any] | None,
    homepage_html: str,
    timeout: float,
    ssl_ctx: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    checked_at = _utc_now_iso()
    repos, explicit_packages = extract_package_and_repo_targets(
        vendor_name, primary_domain, documents=documents, homepage_html=homepage_html
    )

    advisories: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    sources_checked: list[str] = []
    had_error = False

    # 1. Check GitHub Repository Security Advisories for discovered vendor repos (max 2)
    repo_pairs = [(org, repo) for org, repo in repos if repo][:2]
    for org, repo in repo_pairs:
        gh_url = f"{GH_API_BASE_URL}/repos/{urllib.parse.quote(org)}/{urllib.parse.quote(repo)}/security-advisories?per_page=10"
        status, body, _, _ = _http_request(
            gh_url,
            headers={"Accept": "application/vnd.github+json"},
            timeout=min(timeout, 2.2),
            max_bytes=256_000,
            ssl_ctx=ssl_ctx,
        )
        if status == 200 and body:
            sources_checked.append(gh_url)
            try:
                items = json.loads(body.decode("utf-8", errors="replace"))
            except Exception:
                items = []
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    adv_id = str(item.get("ghsa_id") or item.get("cve_id") or "")
                    if not adv_id or adv_id in seen_ids:
                        continue
                    seen_ids.add(adv_id)
                    advisories.append(
                        {
                            "id": adv_id,
                            "cve_id": str(item.get("cve_id") or ""),
                            "severity": str(item.get("severity") or "unknown").lower(),
                            "summary": str(item.get("summary") or "")[:160],
                            "published": str(item.get("published_at") or "")[:10],
                            "source": f"github:{org}/{repo}",
                            "url": str(item.get("html_url") or f"https://github.com/{org}/{repo}/security/advisories/{adv_id}"),
                        }
                    )
        elif status in (403, 429) or status is None:
            had_error = True

    # 2. Build OSV querybatch targets: explicit packages + verified non-ambiguous vendor org packages
    osv_queries: list[tuple[str, str, bool]] = [(eco, pkg, True) for eco, pkg in explicit_packages]
    vendor_orgs = list(dict.fromkeys(org for org, _ in repos))
    # A package guessed from a bare organisation link is unreliable; guess only where repositories are linked.
    for org in list(dict.fromkeys(o for o, _ in repo_pairs))[:2]:
        org_l = org.lower()
        if len(org_l) >= _MIN_NAME_LEN:
            for eco in ("npm", "PyPI"):
                if (eco, org_l) not in {(e, p) for e, p, _ in osv_queries}:
                    osv_queries.append((eco, org_l, False))
    osv_queries = osv_queries[:4]

    if osv_queries:
        batch_payload = json.dumps(
            {"queries": [{"package": {"name": pkg, "ecosystem": eco}} for eco, pkg, _ in osv_queries]}
        ).encode("utf-8")
        status, body, _, _ = _http_request(
            OSV_QUERYBATCH_URL,
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            data=batch_payload,
            timeout=min(timeout, 2.5),
            max_bytes=512_000,
            ssl_ctx=ssl_ctx,
        )
        if status == 200 and body:
            sources_checked.append(OSV_QUERYBATCH_URL)
            try:
                resp_obj = json.loads(body.decode("utf-8", errors="replace"))
            except Exception:
                resp_obj = {}
            results = resp_obj.get("results") if isinstance(resp_obj, dict) else []
            if isinstance(results, list):
                for (eco, pkg, is_explicit), res in zip(osv_queries, results):
                    vulns = res.get("vulns") if isinstance(res, dict) else None
                    if not isinstance(vulns, list):
                        continue
                    for v in vulns[:10]:
                        if not isinstance(v, dict) or not v.get("id"):
                            continue
                        vid = str(v["id"])
                        if vid in seen_ids:
                            continue
                        # For inferred (non-explicit) org packages, only include if explicitly linked
                        # or if the package name matches the vendor's domain stem cleanly.
                        if not is_explicit and not _org_belongs_to_vendor(pkg, vendor_name, primary_domain):
                            continue
                        seen_ids.add(vid)
                        advisories.append(
                            {
                                "id": vid,
                                "cve_id": "",
                                "severity": "unknown",
                                "summary": str(v.get("summary") or f"OSV advisory affecting {eco}:{pkg}")[:160],
                                "published": str(v.get("modified") or "")[:10],
                                "source": f"osv:{eco}:{pkg}",
                                "url": f"https://osv.dev/vulnerability/{urllib.parse.quote(vid)}",
                            }
                        )
        elif status is None or (status >= 500 or status == 429):
            had_error = True

    if not repos and not explicit_packages:
        search_q = urllib.parse.quote_plus(vendor_name or primary_domain)
        return _make_signal(
            "osv_advisories",
            "OSV & GitHub Security Advisories",
            "ask_vendor",
            "No vendor-owned public GitHub repositories or open-source packages were linked on inspected public pages; ask the supplier for its vulnerability disclosure and advisory feed.",
            f"{OSV_WEB_BASE_URL}?q={search_q}",
            checked_at,
            "low",
            {
                "repos_discovered": [],
                "packages_discovered": [],
                "advisory_count": 0,
                "advisories": [],
                "reason": "no_public_repos_or_packages_discovered",
            },
        )

    advisories.sort(key=lambda a: a.get("published", ""), reverse=True)
    high_or_crit = sum(1 for a in advisories if a.get("severity") in ("critical", "high"))
    details = {
        "repos_discovered": [f"{o}/{r}" if r else o for o, r in repos],
        "packages_discovered": [f"{e}:{p}" for e, p in explicit_packages],
        "sources_checked": sources_checked,
        "advisory_count": len(advisories),
        "high_or_critical_count": high_or_crit,
        "advisories": advisories[:8],
    }

    if not sources_checked:
        fallback_url = (
            f"https://github.com/{repo_pairs[0][0]}/{repo_pairs[0][1]}/security/advisories"
            if repo_pairs
            else (
                f"https://github.com/{vendor_orgs[0]}"
                if vendor_orgs
                else f"{OSV_WEB_BASE_URL}?q={urllib.parse.quote_plus(vendor_name or primary_domain)}"
            )
        )
        reason = "api_unavailable_or_rate_limited" if had_error else "no_unambiguous_repos_or_packages_to_query"
        msg = (
            "Public advisory APIs were rate-limited or unavailable during this pass; review the supplier's published advisories directly."
            if had_error
            else (
                f"Only a GitHub organisation link ({vendor_orgs[0]}) was discovered without specific repository or package names; "
                "review the supplier's GitHub advisories directly or ask the supplier for its advisory feed."
            )
        )
        return _make_signal(
            "osv_advisories",
            "OSV & GitHub Security Advisories",
            "ask_vendor",
            msg,
            fallback_url,
            checked_at,
            "low",
            {**details, "reason": reason},
        )

    if not advisories:
        cite = (
            f"https://github.com/{repo_pairs[0][0]}/{repo_pairs[0][1]}/security/advisories"
            if repo_pairs
            else f"{OSV_WEB_BASE_URL}?q={urllib.parse.quote_plus(vendor_orgs[0] if vendor_orgs else primary_domain)}"
        )
        checked_label = ", ".join(details["repos_discovered"][:2] + details["packages_discovered"][:2])
        return _make_signal(
            "osv_advisories",
            "OSV & GitHub Security Advisories",
            "clear",
            f"No published OSV or GitHub Security Advisories found for discovered supplier repositories/packages ({checked_label}).",
            cite,
            checked_at,
            "medium",
            details,
        )

    # Published advisories are healthy transparency too, but high/critical count warrants review.
    status_val = "watch" if (high_or_crit > 0 or len(advisories) >= 3) else "info"
    cite_url = advisories[0]["url"]
    sev_note = f" ({high_or_crit} high/critical)" if high_or_crit else ""
    summary = (
        f"{len(advisories)} public security advisory/advisories found across discovered supplier repositories/packages"
        f"{sev_note}; latest: {advisories[0]['id']} ({advisories[0]['published'] or 'undated'})."
    )
    return _make_signal(
        "osv_advisories",
        "OSV & GitHub Security Advisories",
        status_val,
        summary,
        cite_url,
        checked_at,
        "high",
        details,
    )


# ---------------------------------------------------------------------------
# 3. RFC 9116 security.txt
# ---------------------------------------------------------------------------


def parse_security_txt(text: str, url: str, *, now: datetime | None = None) -> dict[str, Any]:
    """Parse an RFC 9116 security.txt document and validate its Expires timestamp."""
    raw = (text or "").strip()
    is_html = raw.lower().startswith("<!doctype html") or "<html" in raw[:300].lower()
    if not raw or is_html:
        return {"valid": False, "reason": "html_or_empty", "url": url}

    pgp_signed = "-----BEGIN PGP SIGNED MESSAGE-----" in raw
    fields: dict[str, list[str]] = {}
    in_pgp_sig = False
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("-----BEGIN PGP SIGNATURE-----"):
            in_pgp_sig = True
            continue
        if stripped.startswith("-----END PGP SIGNATURE-----"):
            in_pgp_sig = False
            continue
        if in_pgp_sig or not stripped or stripped.startswith("#") or stripped.startswith("-----"):
            continue
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        k_norm = key.strip().lower()
        v_clean = val.strip()
        if k_norm in ("hash",):  # PGP header
            continue
        if v_clean:
            fields.setdefault(k_norm, []).append(v_clean)

    contacts = fields.get("contact", [])
    if not contacts:
        return {"valid": False, "reason": "missing_contact", "url": url}

    expires_raw = (fields.get("expires") or [""])[0]
    ref_now = now or datetime.now(timezone.utc)
    expires_status = "missing_expires"
    days_until_expiry: int | None = None
    expired = False

    if expires_raw:
        parsed_dt: datetime | None = None
        iso_candidate = expires_raw.replace("Z", "+00:00")
        try:
            parsed_dt = datetime.fromisoformat(iso_candidate)
            if parsed_dt.tzinfo is None:
                parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
        except ValueError:
            try:
                parsed_dt = datetime.strptime(expires_raw[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                parsed_dt = None
        if parsed_dt is None:
            expires_status = "invalid_expires"
        else:
            delta_days = (parsed_dt - ref_now).days
            days_until_expiry = delta_days
            if parsed_dt < ref_now:
                expired = True
                expires_status = "expired"
            elif delta_days <= 30:
                expires_status = "expiring_soon"
            else:
                expires_status = "valid"

    return {
        "valid": True,
        "url": url,
        "contacts": contacts[:5],
        "expires": expires_raw,
        "expires_status": expires_status,
        "expired": expired,
        "days_until_expiry": days_until_expiry,
        "policy": (fields.get("policy") or [])[:3],
        "encryption": (fields.get("encryption") or [])[:3],
        "canonical": (fields.get("canonical") or [])[:3],
        "acknowledgments": (fields.get("acknowledgments") or fields.get("acknowledgements") or [])[:3],
        "preferred_languages": (fields.get("preferred-languages") or [""])[0],
        "pgp_signed": pgp_signed,
    }


def _check_security_txt(
    primary_domain: str,
    documents: list[Any] | None,
    timeout: float,
    ssl_ctx: ssl.SSLContext | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    checked_at = _utc_now_iso()
    primary_url = f"https://{primary_domain}/.well-known/security.txt"

    # Reuse already-fetched security.txt if supplied in documents
    if documents:
        for doc in documents:
            u = str(_doc_get(doc, "final_url") or _doc_get(doc, "requested_url") or "")
            if u.lower().rstrip("/").endswith("security.txt") and _doc_get(doc, "outcome") == "ok":
                txt = str(_doc_get(doc, "extracted_text", ""))
                parsed = parse_security_txt(txt, u, now=now)
                if parsed.get("valid"):
                    return _build_security_txt_signal(parsed, checked_at)

    had_network_error = False
    for cand_url in (primary_url, f"https://{primary_domain}/security.txt"):
        status, body, final_url, _ = _http_request(
            cand_url,
            headers={"Accept": "text/plain, */*;q=0.5"},
            timeout=min(timeout, 2.5),
            max_bytes=64_000,
            ssl_ctx=ssl_ctx,
        )
        if status == 200 and body:
            parsed = parse_security_txt(body.decode("utf-8", errors="replace"), final_url, now=now)
            if parsed.get("valid"):
                return _build_security_txt_signal(parsed, checked_at)
        elif status is None or status in (403, 429, 500, 502, 503, 504):
            had_network_error = True

    if had_network_error:
        return _make_signal(
            "security_txt",
            "RFC 9116 security.txt",
            "ask_vendor",
            "Could not retrieve /.well-known/security.txt due to a network error or access restriction; confirm vulnerability reporting contact with the supplier.",
            primary_url,
            checked_at,
            "low",
            {"valid": False, "reason": "fetch_error_or_blocked"},
        )

    return _make_signal(
        "security_txt",
        "RFC 9116 security.txt",
        "info",
        "No valid RFC 9116 security.txt file was found at /.well-known/security.txt or /security.txt.",
        primary_url,
        checked_at,
        "high",
        {"valid": False, "reason": "not_published"},
    )


def _build_security_txt_signal(parsed: dict[str, Any], checked_at: str) -> dict[str, Any]:
    exp_status = parsed["expires_status"]
    days = parsed["days_until_expiry"]
    contact = parsed["contacts"][0]
    signed_note = " (PGP-signed)" if parsed.get("pgp_signed") else ""

    if exp_status == "expired":
        status = "watch"
        summary = f"Published RFC 9116 security.txt{signed_note} with contact {contact}, but Expires ({parsed['expires']}) is expired."
    elif exp_status == "expiring_soon":
        status = "watch"
        summary = f"Published RFC 9116 security.txt{signed_note} with contact {contact}; Expires in {days} day(s) ({parsed['expires']})."
    elif exp_status in ("missing_expires", "invalid_expires"):
        status = "info"
        summary = f"Published security.txt{signed_note} with contact {contact}, but RFC 9116 Expires field is missing or malformed."
    else:
        status = "clear"
        summary = f"Valid RFC 9116 security.txt{signed_note} published with contact {contact}; valid for {days} more day(s)."

    return _make_signal(
        "security_txt",
        "RFC 9116 security.txt",
        status,
        summary,
        parsed["url"],
        checked_at,
        "high",
        parsed,
    )


# ---------------------------------------------------------------------------
# 4. Lookalike / Typosquat Domain Detection (bounded <= 15, <= 3s)
# ---------------------------------------------------------------------------


def generate_lookalike_candidates(
    domain: str,
    max_candidates: int = MAX_LOOKALIKE_CANDIDATES,
) -> list[tuple[str, str]]:
    """Generate targeted, deterministic dnstwist-style lookalike domain permutations.

    Returns a bounded list of ``(candidate_domain, permutation_kind)`` tuples,
    capped at ``min(max_candidates, 15)``.
    """
    cap = max(1, min(max_candidates, MAX_LOOKALIKE_CANDIDATES))
    dom = (domain or "").strip().lower().rstrip(".")
    if not dom or "." not in dom or is_ip_or_localhost(dom):
        return []
    label, tld = dom.split(".", 1)
    if len(label) < 3 or not re.fullmatch(r"[a-z0-9-]+", label):
        return []

    candidates: list[tuple[str, str]] = []
    seen: set[str] = {dom}

    def _add(cand: str, kind: str) -> None:
        if len(candidates) >= cap:
            return
        if cand not in seen and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}\.[a-z0-9.-]+", cand):
            seen.add(cand)
            candidates.append((cand, kind))

    # 1. High-risk brand-phishing hyphenated keywords (highest value for TPRM)
    for kw in ("login", "security", "support", "app"):
        _add(f"{label}-{kw}.{tld}", "phishing_keyword")

    # 2. Common TLD swaps
    for alt_tld in ("com", "co", "io", "app", "net", "org"):
        if alt_tld != tld:
            _add(f"{label}.{alt_tld}", "tld_swap")
            if sum(1 for _, k in candidates if k == "tld_swap") >= 3:
                break

    # 3. Adjacent character transposition
    for i in range(len(label) - 1):
        if label[i] != label[i + 1]:
            swapped = label[:i] + label[i + 1] + label[i] + label[i + 2 :]
            _add(f"{swapped}.{tld}", "transposition")
            if sum(1 for _, k in candidates if k == "transposition") >= 2:
                break

    # 4. Single character omission (interior preferred)
    if len(label) >= 4:
        for idx in (len(label) // 2, len(label) - 1, 1):
            omitted = label[:idx] + label[idx + 1 :]
            if len(omitted) >= 3:
                _add(f"{omitted}.{tld}", "omission")
                if sum(1 for _, k in candidates if k == "omission") >= 2:
                    break

    # 5. Homoglyph / visual lookalike substitutions
    homoglyphs = (("l", "1"), ("o", "0"), ("m", "rn"), ("rn", "m"), ("i", "l"), ("vv", "w"))
    for old, new in homoglyphs:
        if old in label:
            sub = label.replace(old, new, 1)
            _add(f"{sub}.{tld}", "homoglyph")
            if sum(1 for _, k in candidates if k == "homoglyph") >= 2:
                break

    # 6. Character doubling
    for i in range(1, len(label)):
        if label[i].isalpha():
            doubled = label[:i] + label[i] + label[i:]
            _add(f"{doubled}.{tld}", "repetition")
            if sum(1 for _, k in candidates if k == "repetition") >= 2:
                break

    return candidates[:cap]


def _check_lookalike_domains(
    primary_domain: str,
    timeout: float,
    budget: float,
    ssl_ctx: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    checked_at = _utc_now_iso()
    base_doh_url = f"{DOH_ENDPOINT}?name={urllib.parse.quote(primary_domain)}&type=A"
    candidates = generate_lookalike_candidates(primary_domain, max_candidates=MAX_LOOKALIKE_CANDIDATES)
    if not candidates:
        return _make_signal(
            "lookalike_domains",
            "Lookalike & Typosquat Domains",
            "ask_vendor",
            "Domain is too short or non-standard for automated lookalike permutation checks.",
            base_doh_url,
            checked_at,
            "low",
            {"checked_count": 0, "resolved_count": 0, "resolved": []},
        )

    effective_budget = min(LOOKALIKE_MAX_BUDGET_SECONDS, max(0.8, budget))
    per_req_timeout = min(timeout, 1.8, effective_budget)
    deadline = time.monotonic() + effective_budget

    primary_ips: set[str] = set()
    resolved: list[dict[str, Any]] = []
    checked_count = 0
    failed_count = 0

    pool = ThreadPoolExecutor(max_workers=8)
    try:
        primary_fut = pool.submit(_doh_query_json, primary_domain, "A", per_req_timeout, ssl_ctx=ssl_ctx)
        cand_futs = {
            pool.submit(_doh_query_json, cand, "A", per_req_timeout, ssl_ctx=ssl_ctx): (cand, kind)
            for cand, kind in candidates
        }

        try:
            p_payload, _ = primary_fut.result(timeout=max(0.2, deadline - time.monotonic()))
            primary_ips = set(_extract_doh_answers(p_payload, strip_txt_quotes=False))
        except Exception:
            primary_ips = set()

        rem = max(0.2, deadline - time.monotonic())
        try:
            for fut in as_completed(cand_futs, timeout=rem):
                cand, kind = cand_futs[fut]
                try:
                    payload, url = fut.result()
                except Exception:
                    failed_count += 1
                    continue
                if payload is None:
                    failed_count += 1
                    continue
                checked_count += 1
                rcode = payload.get("Status")
                ips = [
                    str(a.get("data", "")).strip()
                    for a in (payload.get("Answer") or [])
                    if isinstance(a, dict) and a.get("type") in (1, 5) and a.get("data")
                ]
                if rcode == 0 and ips:
                    shares_ip = bool(primary_ips and (set(ips) & primary_ips))
                    resolved.append(
                        {
                            "domain": cand,
                            "kind": kind,
                            "ips": ips[:3],
                            "shares_primary_ip": shares_ip,
                            "url": url,
                        }
                    )
        except TimeoutError:
            pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    resolved.sort(key=lambda r: (0 if r["kind"] == "phishing_keyword" else 1, r["shares_primary_ip"], r["domain"]))
    external_resolved = [r for r in resolved if not r["shares_primary_ip"]]
    phishing_external = [r for r in external_resolved if r["kind"] == "phishing_keyword"]

    details = {
        "candidates_generated": len(candidates),
        "checked_count": checked_count,
        "failed_count": failed_count,
        "resolved_count": len(resolved),
        "external_ip_count": len(external_resolved),
        "phishing_keyword_external_count": len(phishing_external),
        "resolved": resolved,
        "caveat": "Resolving lookalike domains may be defensive vendor registrations, parked domains, or unrelated businesses; verify ownership before treating as impersonation.",
    }

    if checked_count == 0:
        return _make_signal(
            "lookalike_domains",
            "Lookalike & Typosquat Domains",
            "ask_vendor",
            "DNS-over-HTTPS lookalike resolution did not complete within the time budget; ask the supplier about brand-impersonation monitoring.",
            base_doh_url,
            checked_at,
            "low",
            details,
        )

    if not resolved:
        return _make_signal(
            "lookalike_domains",
            "Lookalike & Typosquat Domains",
            "clear",
            f"None of {checked_count} targeted lookalike permutations resolved in public DNS.",
            base_doh_url,
            checked_at,
            "medium",
            details,
        )

    sample = ", ".join(r["domain"] for r in (external_resolved or resolved)[:3])
    if phishing_external or len(external_resolved) >= 4:
        status = "watch"
        confidence = "medium"
        summary = (
            f"{len(external_resolved)} of {checked_count} lookalike permutations resolved to external IPs "
            f"(including {sample}); confirm whether these are defensive registrations or impersonation risks."
        )
    elif external_resolved:
        status = "info"
        confidence = "low"
        summary = (
            f"{len(external_resolved)} of {checked_count} lookalike permutations resolved to external IPs "
            f"({sample}); may be unrelated sites or defensive registrations."
        )
    else:
        status = "info"
        confidence = "medium"
        summary = (
            f"{len(resolved)} of {checked_count} lookalike permutations resolved to the supplier's own IP ({sample}), "
            "consistent with defensive registrations."
        )

    cite_url = (external_resolved[0]["url"] if external_resolved else resolved[0]["url"])
    return _make_signal(
        "lookalike_domains",
        "Lookalike & Typosquat Domains",
        status,
        summary,
        cite_url,
        checked_at,
        confidence,
        details,
    )


# ---------------------------------------------------------------------------
# 5. Deep Email Security & DNSSEC Posture
# ---------------------------------------------------------------------------


def parse_mta_sts_policy(text: str) -> dict[str, Any]:
    """Parse an RFC 8461 /.well-known/mta-sts.txt policy file."""
    mode = ""
    max_age: int | None = None
    mx_hosts: list[str] = []
    version = ""
    for line in (text or "").splitlines():
        stripped = line.strip()
        if ":" not in stripped:
            continue
        k, v = stripped.split(":", 1)
        k_l = k.strip().lower()
        v_s = v.strip()
        if k_l == "version":
            version = v_s
        elif k_l == "mode":
            mode = v_s.lower()
        elif k_l == "max_age":
            try:
                max_age = int(v_s)
            except ValueError:
                pass
        elif k_l == "mx" and v_s:
            mx_hosts.append(v_s)
    valid = version.upper() == "STSV1" and mode in ("enforce", "testing", "none")
    return {
        "valid": valid,
        "version": version,
        "mode": mode or "unknown",
        "max_age": max_age,
        "mx": mx_hosts[:6],
    }


def parse_email_security_records(
    domain: str,
    *,
    txt_records: list[str] | None = None,
    dmarc_records: list[str] | None = None,
    mta_sts_txt: list[str] | None = None,
    mta_sts_policy: dict[str, Any] | None = None,
    tls_rpt_txt: list[str] | None = None,
    bimi_txt: list[str] | None = None,
    dnssec_ad: bool | None = None,
    mx_records: list[str] | None = None,
    existing_dns_posture: dict[str, Any] | None = None,
    txt_checked: bool | None = None,
    dmarc_checked: bool | None = None,
) -> dict[str, Any]:
    """Pure parser for deep email authentication & DNSSEC posture."""
    txt_list = list(txt_records or [])
    dmarc_list = list(dmarc_records or [])
    existing = existing_dns_posture or {}

    # SPF
    spf_rec = next((r for r in txt_list if r.lower().startswith("v=spf1")), "")
    if spf_rec:
        if re.search(r"(?:^|\s)-all(?:\s|$)", spf_rec):
            spf_policy = "hardfail (-all)"
        elif re.search(r"(?:^|\s)~all(?:\s|$)", spf_rec):
            spf_policy = "softfail (~all)"
        elif re.search(r"(?:^|\s)\?all(?:\s|$)", spf_rec):
            spf_policy = "neutral (?all)"
        elif re.search(r"(?:^|\s)\+all(?:\s|$)", spf_rec):
            spf_policy = "pass-all (+all)"
        else:
            spf_policy = "present"
        spf_present = True
    elif existing.get("spf_policy") and existing.get("spf_policy") != "unavailable":
        spf_policy = str(existing["spf_policy"])
        spf_present = bool(existing.get("spf_present", spf_policy != "missing"))
    elif txt_checked is False or (txt_checked is None and existing.get("spf_policy") == "unavailable" and not txt_list):
        spf_policy = "unavailable"
        spf_present = False
    else:
        spf_policy = "missing"
        spf_present = False

    # DMARC depth
    dmarc_rec = next((r for r in dmarc_list if "v=dmarc1" in r.lower()), "")
    dmarc_sp = ""
    dmarc_pct: int | None = None
    dmarc_ruf = False
    if dmarc_rec:
        dmarc_present = True
        p_m = re.search(r"\bp=(reject|quarantine|none)\b", dmarc_rec, re.IGNORECASE)
        dmarc_policy = p_m.group(1).lower() if p_m else "present"
        sp_m = re.search(r"\bsp=(reject|quarantine|none)\b", dmarc_rec, re.IGNORECASE)
        dmarc_sp = sp_m.group(1).lower() if sp_m else ""
        pct_m = re.search(r"\bpct=(\d{1,3})\b", dmarc_rec, re.IGNORECASE)
        if pct_m:
            dmarc_pct = int(pct_m.group(1))
        dmarc_rua = bool(re.search(r"\brua=", dmarc_rec, re.IGNORECASE))
        dmarc_ruf = bool(re.search(r"\bruf=", dmarc_rec, re.IGNORECASE))
    elif existing.get("dmarc_policy") and existing.get("dmarc_policy") != "unavailable":
        dmarc_policy = str(existing["dmarc_policy"])
        dmarc_present = bool(existing.get("dmarc_present", dmarc_policy != "missing"))
        dmarc_rua = bool(existing.get("dmarc_reporting", False))
    elif dmarc_checked is False or (dmarc_checked is None and existing.get("dmarc_policy") == "unavailable" and not dmarc_list):
        dmarc_policy = "unavailable"
        dmarc_present = False
        dmarc_rua = False
    else:
        dmarc_present = False
        dmarc_policy = "missing"
        dmarc_rua = False

    # MTA-STS
    sts_rec = next((r for r in (mta_sts_txt or []) if "v=stsv1" in r.lower()), "")
    sts_id_m = re.search(r"\bid=([A-Za-z0-9]+)", sts_rec) if sts_rec else None
    sts_pol = mta_sts_policy or {}
    mta_sts_info = {
        "txt_present": bool(sts_rec),
        "id": sts_id_m.group(1) if sts_id_m else "",
        "policy_valid": bool(sts_pol.get("valid", False)),
        "mode": str(sts_pol.get("mode", "not_published" if not sts_rec else "unknown")),
        "max_age": sts_pol.get("max_age"),
        "policy_url": f"https://mta-sts.{domain}/.well-known/mta-sts.txt" if sts_rec else "",
    }

    # TLS-RPT
    tlsrpt_rec = next((r for r in (tls_rpt_txt or []) if "v=tlsrptv1" in r.lower()), "")
    tls_rpt_info = {
        "present": bool(tlsrpt_rec),
        "rua_present": bool(re.search(r"\brua=", tlsrpt_rec, re.IGNORECASE)) if tlsrpt_rec else False,
    }

    # BIMI
    bimi_rec = next((r for r in (bimi_txt or []) if "v=bimi1" in r.lower()), "")
    bimi_logo = ""
    bimi_auth = ""
    if bimi_rec:
        l_m = re.search(r"\bl=([^\s;]+)", bimi_rec, re.IGNORECASE)
        a_m = re.search(r"\ba=([^\s;]+)", bimi_rec, re.IGNORECASE)
        bimi_logo = l_m.group(1) if l_m else ""
        bimi_auth = a_m.group(1) if a_m else ""
    bimi_info = {
        "present": bool(bimi_rec),
        "logo_url": bimi_logo,
        "authority_url": bimi_auth,
    }

    has_mx = bool(mx_records) or bool(existing.get("mx_hosts"))

    return {
        "domain": domain,
        "spf_present": spf_present,
        "spf_policy": spf_policy,
        "dmarc_present": dmarc_present,
        "dmarc_policy": dmarc_policy,
        "dmarc_subdomain_policy": dmarc_sp,
        "dmarc_pct": dmarc_pct,
        "dmarc_rua_present": dmarc_rua,
        "dmarc_ruf_present": dmarc_ruf,
        "mta_sts": mta_sts_info,
        "tls_rpt": tls_rpt_info,
        "bimi": bimi_info,
        "dnssec_validated": dnssec_ad,
        "mx_present": has_mx,
        "sources": {
            "dmarc": f"{DOH_ENDPOINT}?name={urllib.parse.quote('_dmarc.' + domain)}&type=TXT",
            "spf": f"{DOH_ENDPOINT}?name={urllib.parse.quote(domain)}&type=TXT",
            "mta_sts_txt": f"{DOH_ENDPOINT}?name={urllib.parse.quote('_mta-sts.' + domain)}&type=TXT",
            "tls_rpt": f"{DOH_ENDPOINT}?name={urllib.parse.quote('_smtp._tls.' + domain)}&type=TXT",
            "bimi": f"{DOH_ENDPOINT}?name={urllib.parse.quote('default._bimi.' + domain)}&type=TXT",
            "dnssec": f"{DOH_ENDPOINT}?name={urllib.parse.quote(domain)}&type=A&do=1",
        },
    }


def _check_email_security(
    primary_domain: str,
    dns_posture: dict[str, Any] | None,
    timeout: float,
    ssl_ctx: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    checked_at = _utc_now_iso()
    dmarc_url = f"{DOH_ENDPOINT}?name={urllib.parse.quote('_dmarc.' + primary_domain)}&type=TXT"
    per_timeout = min(timeout, 2.2)

    need_base = not (
        dns_posture
        and dns_posture.get("spf_policy") not in (None, "", "unavailable")
        and dns_posture.get("dmarc_policy") not in (None, "", "unavailable")
        and dns_posture.get("mx_checked", True)
    )
    pool = ThreadPoolExecutor(max_workers=7)
    try:
        futs: dict[str, Any] = {
            "mta_sts": pool.submit(_doh_query_json, f"_mta-sts.{primary_domain}", "TXT", per_timeout, ssl_ctx=ssl_ctx),
            "tls_rpt": pool.submit(_doh_query_json, f"_smtp._tls.{primary_domain}", "TXT", per_timeout, ssl_ctx=ssl_ctx),
            "bimi": pool.submit(_doh_query_json, f"default._bimi.{primary_domain}", "TXT", per_timeout, ssl_ctx=ssl_ctx),
            "dnssec": pool.submit(_doh_query_json, primary_domain, "A", per_timeout, dnssec_ok=True, ssl_ctx=ssl_ctx),
            "dmarc": pool.submit(_doh_query_json, f"_dmarc.{primary_domain}", "TXT", per_timeout, ssl_ctx=ssl_ctx),
        }
        if need_base:
            futs["txt"] = pool.submit(_doh_query_json, primary_domain, "TXT", per_timeout, ssl_ctx=ssl_ctx)
            futs["mx"] = pool.submit(_doh_query_json, primary_domain, "MX", per_timeout, ssl_ctx=ssl_ctx)

        results: dict[str, dict[str, Any] | None] = {}
        for key, fut in futs.items():
            try:
                payload, _ = fut.result(timeout=per_timeout + 0.4)
                results[key] = payload
            except Exception:
                results[key] = None
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    any_doh_ok = any(v is not None for v in results.values())
    if not any_doh_ok and not dns_posture:
        return _make_signal(
            "email_security",
            "Email Security & DNSSEC",
            "ask_vendor",
            "DNS-over-HTTPS queries for email authentication records failed; ask the supplier to confirm DMARC, SPF, MTA-STS, and DNSSEC configuration.",
            dmarc_url,
            checked_at,
            "low",
            {"domain": primary_domain, "reason": "doh_unavailable"},
        )

    mta_sts_txt = _extract_doh_answers(results.get("mta_sts"))
    mta_sts_policy: dict[str, Any] | None = None
    if any("v=stsv1" in r.lower() for r in mta_sts_txt):
        pol_url = f"https://mta-sts.{primary_domain}/.well-known/mta-sts.txt"
        st, body, _, _ = _http_request(pol_url, timeout=min(timeout, 1.8), max_bytes=32_000, ssl_ctx=ssl_ctx)
        if st == 200 and body:
            mta_sts_policy = parse_mta_sts_policy(body.decode("utf-8", errors="replace"))

    dnssec_payload = results.get("dnssec")
    dnssec_ad: bool | None = bool(dnssec_payload.get("AD")) if isinstance(dnssec_payload, dict) else None

    def _doh_ok(key: str) -> bool:
        p = results.get(key)
        return isinstance(p, dict) and p.get("Status", 0) in (0, 3)

    txt_ok = _doh_ok("txt") if need_base else bool(dns_posture and dns_posture.get("spf_checked", True))
    dmarc_ok = _doh_ok("dmarc")

    details = parse_email_security_records(
        primary_domain,
        txt_records=_extract_doh_answers(results.get("txt")),
        dmarc_records=_extract_doh_answers(results.get("dmarc")),
        mta_sts_txt=mta_sts_txt,
        mta_sts_policy=mta_sts_policy,
        tls_rpt_txt=_extract_doh_answers(results.get("tls_rpt")),
        bimi_txt=_extract_doh_answers(results.get("bimi")),
        dnssec_ad=dnssec_ad,
        mx_records=_extract_doh_answers(results.get("mx"), strip_txt_quotes=False),
        existing_dns_posture=dns_posture,
        txt_checked=txt_ok,
        dmarc_checked=dmarc_ok,
    )

    dmarc_p = details["dmarc_policy"]
    spf_p = details["spf_policy"]
    rua = details["dmarc_rua_present"]
    sts = details["mta_sts"]
    tlsrpt = details["tls_rpt"]
    bimi = details["bimi"]

    # Determine status
    if dmarc_p in ("reject", "quarantine") and details["spf_present"] and spf_p != "pass-all (+all)":
        status = "clear"
    elif (
        not details["dmarc_present"]
        and not details["spf_present"]
        and details["mx_present"]
        and dmarc_p != "unavailable"
        and spf_p != "unavailable"
    ) or spf_p == "pass-all (+all)":
        status = "alert"
    else:
        status = "watch"

    extras: list[str] = []
    if sts["txt_present"]:
        extras.append(f"MTA-STS ({sts['mode']})")
    else:
        extras.append("no MTA-STS")
    extras.append("TLS-RPT" if tlsrpt["present"] else "no TLS-RPT")
    if bimi["present"]:
        extras.append("BIMI")
    if dnssec_ad is True:
        extras.append("DNSSEC validated")
    elif dnssec_ad is False:
        extras.append("DNSSEC unsigned")

    dmarc_str = f"DMARC {dmarc_p}" + (" with RUA" if rua else (" (no RUA)" if details["dmarc_present"] else ""))
    summary = f"{dmarc_str}; SPF {spf_p}; {', '.join(extras)}."

    return _make_signal(
        "email_security",
        "Email Security & DNSSEC",
        status,
        summary,
        dmarc_url,
        checked_at,
        "high",
        details,
    )


# ---------------------------------------------------------------------------
# 6. TLS & Transport Hygiene
# ---------------------------------------------------------------------------


def _parse_hsts_header(header_val: str | None) -> dict[str, Any]:
    raw = (header_val or "").strip()
    if not raw:
        return {"present": False, "max_age": None, "include_subdomains": False, "preload": False}
    ma_m = re.search(r"max-age=(\d+)", raw, re.IGNORECASE)
    return {
        "present": True,
        "max_age": int(ma_m.group(1)) if ma_m else None,
        "include_subdomains": "includesubdomains" in raw.lower(),
        "preload": "preload" in raw.lower(),
    }


def summarise_tls_hygiene(
    tls_posture: dict[str, Any] | None,
    vendor_url: str,
    *,
    security_headers: dict[str, str] | None = None,
    checked_at: str | None = None,
) -> dict[str, Any]:
    """Summarise TLS posture (version, cert expiry, issuer, HSTS and HTTP headers)."""
    ts = checked_at or _utc_now_iso()
    posture = tls_posture or {}
    target_url = str(posture.get("url") or vendor_url or "")

    if not posture or posture.get("error") or not posture.get("tls_version"):
        err = posture.get("error") or "Live TLS posture was not available."
        return _make_signal(
            "tls_hygiene",
            "TLS & Transport Hygiene",
            "ask_vendor",
            f"Unable to verify live TLS hygiene ({err}); confirm TLS 1.2+/1.3 enforcement and HSTS with the supplier.",
            target_url,
            ts,
            "low",
            {"error": err, "tls_version": None},
        )

    tls_ver = str(posture.get("tls_version") or "")
    days_rem = posture.get("cert_days_remaining")
    issuer = str(posture.get("cert_issuer") or "Unknown CA")
    hsts_raw = posture.get("hsts_header") or (security_headers or {}).get("strict-transport-security")
    hsts_info = _parse_hsts_header(hsts_raw)
    hsts_present = bool(posture.get("hsts_present") or hsts_info["present"])
    http_redirect = posture.get("http_to_https_redirect")

    sec_hdrs: dict[str, str] = {}
    if security_headers:
        for hdr in (
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "permissions-policy",
        ):
            if security_headers.get(hdr):
                sec_hdrs[hdr] = security_headers[hdr][:240]

    deprecated_tls = tls_ver in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1")
    expired_cert = isinstance(days_rem, int) and days_rem <= 0
    expiring_soon = isinstance(days_rem, int) and 0 < days_rem <= 14

    issues: list[str] = []
    if deprecated_tls:
        issues.append(f"deprecated protocol ({tls_ver})")
    if expired_cert:
        issues.append("certificate expired")
    elif expiring_soon:
        issues.append(f"certificate expires in {days_rem} day(s)")
    if not hsts_present:
        issues.append("HSTS header not observed")
    if http_redirect is False:
        issues.append("HTTP-to-HTTPS redirect not observed")

    if deprecated_tls or expired_cert:
        status = "alert"
    elif issues:
        status = "watch"
    else:
        status = "clear"

    expiry_str = f", expires in {days_rem} day(s)" if isinstance(days_rem, int) else ""
    hsts_str = (
        f"HSTS enabled (max-age={hsts_info['max_age']})"
        if hsts_present and hsts_info["max_age"] is not None
        else ("HSTS enabled" if hsts_present else "HSTS not observed")
    )
    summary = f"{tls_ver} with {issuer} certificate{expiry_str}; {hsts_str}."
    if issues:
        summary += f" Attention: {', '.join(issues)}."

    details = {
        "host": posture.get("host", ""),
        "tls_version": tls_ver,
        "cipher": posture.get("cipher"),
        "cert_issuer": issuer,
        "cert_not_after": posture.get("cert_not_after"),
        "cert_days_remaining": days_rem,
        "hsts_present": hsts_present,
        "hsts_header": hsts_raw,
        "hsts_max_age": hsts_info["max_age"],
        "hsts_include_subdomains": hsts_info["include_subdomains"],
        "hsts_preload": hsts_info["preload"],
        "http_to_https_redirect": http_redirect,
        "security_headers": sec_hdrs,
        "issues": issues,
    }

    return _make_signal(
        "tls_hygiene",
        "TLS & Transport Hygiene",
        status,
        summary,
        target_url,
        ts,
        "high",
        details,
    )


def _check_tls_hygiene(
    vendor_url: str,
    tls_posture: dict[str, Any] | None,
    timeout: float,
) -> dict[str, Any]:
    checked_at = _utc_now_iso()
    posture = tls_posture
    if not posture:
        posture, _ = inspect_tls_posture(vendor_url, timeout=min(timeout, 2.5))
    return summarise_tls_hygiene(posture, vendor_url, checked_at=checked_at)


# ---------------------------------------------------------------------------
# 7. Public Status & Incident History Depth (12m count + rough MTTR)
# ---------------------------------------------------------------------------


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def analyse_statuspage_incidents(
    incidents_payload: dict[str, Any],
    source_url: str,
    *,
    statuspage_info: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Analyse Statuspage /api/v2/incidents.json for 12-month volume and rough MTTR."""
    ref_now = now or datetime.now(timezone.utc)
    cutoff_12m = ref_now - timedelta(days=365)
    cutoff_90d = ref_now - timedelta(days=90)

    page = incidents_payload.get("page") if isinstance(incidents_payload, dict) else {}
    incidents = incidents_payload.get("incidents") if isinstance(incidents_payload, dict) else []
    if not isinstance(incidents, list):
        incidents = []

    count_12m = 0
    count_90d = 0
    major_critical_12m = 0
    active_incidents: list[dict[str, str]] = []
    durations_min: list[float] = []
    latest_incident: dict[str, Any] | None = None

    for inc in incidents:
        if not isinstance(inc, dict):
            continue
        created_dt = _parse_iso_dt(inc.get("created_at") or inc.get("started_at"))
        resolved_dt = _parse_iso_dt(inc.get("resolved_at"))
        status_str = str(inc.get("status") or "").lower()
        impact_str = str(inc.get("impact") or "none").lower()
        name_str = str(inc.get("name") or "")[:140]

        if latest_incident is None and name_str:
            latest_incident = {
                "name": name_str,
                "status": status_str,
                "impact": impact_str,
                "created_at": str(inc.get("created_at") or "")[:10],
                "shortlink": str(inc.get("shortlink") or ""),
            }

        if status_str in ("investigating", "identified", "monitoring"):
            active_incidents.append({"name": name_str, "status": status_str, "impact": impact_str})

        if created_dt is not None and created_dt >= cutoff_12m:
            count_12m += 1
            if created_dt >= cutoff_90d:
                count_90d += 1
            if impact_str in ("major", "critical"):
                major_critical_12m += 1
            if resolved_dt is not None and resolved_dt >= created_dt:
                dur_mins = (resolved_dt - created_dt).total_seconds() / 60.0
                if dur_mins <= 30 * 24 * 60:  # ignore >30d backfilled anomalies
                    durations_min.append(dur_mins)

    median_mttr = round(statistics.median(durations_min), 1) if durations_min else None
    mean_mttr = round(statistics.mean(durations_min), 1) if durations_min else None
    indicator = str((statuspage_info or {}).get("indicator") or "")
    if not indicator:
        if any(a["impact"] in ("critical", "major") for a in active_incidents):
            indicator = "major"
        elif active_incidents:
            indicator = "minor"
        else:
            indicator = "none"

    return {
        "page_name": str((page or {}).get("name") or (statuspage_info or {}).get("page_name") or ""),
        "page_url": str((page or {}).get("url") or (statuspage_info or {}).get("page_url") or ""),
        "api_url": source_url,
        "current_indicator": indicator,
        "total_incidents_returned": len(incidents),
        "incidents_last_12m": count_12m,
        "incidents_last_90d": count_90d,
        "major_or_critical_12m": major_critical_12m,
        "active_incident_count": len(active_incidents),
        "rough_mttr_median_minutes": median_mttr,
        "rough_mttr_mean_minutes": mean_mttr,
        "mttr_sample_size": len(durations_min),
        "latest_incident": latest_incident,
    }


def _discover_status_origins(
    primary_domain: str,
    statuspage_info: dict[str, Any] | None,
    documents: list[Any] | None,
    homepage_html: str,
) -> list[str]:
    origins: list[str] = []
    seen: set[str] = set()

    def _add(url: str) -> None:
        if not url:
            return
        parsed = urllib.parse.urlparse(url.strip())
        if parsed.scheme in ("http", "https") and parsed.netloc:
            origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
            if origin not in seen:
                seen.add(origin)
                origins.append(origin)

    if statuspage_info:
        _add(str(statuspage_info.get("api_url") or ""))
        _add(str(statuspage_info.get("page_url") or ""))

    status_url_re = re.compile(
        r"https?://[a-z0-9.-]*(?:status[a-z0-9.-]*|statuspage\.io)[a-z0-9.-]*",
        re.IGNORECASE,
    )

    stem = primary_domain.split(".")[0].lower() if primary_domain else ""

    def _is_vendor_status_host(url: str) -> bool:
        h = (urllib.parse.urlparse(url).hostname or "").lower()
        if not h:
            return False
        return (bool(stem) and stem in h) or h.endswith(".statuspage.io")

    if documents:
        for doc in documents:
            u = str(_doc_get(doc, "final_url") or _doc_get(doc, "requested_url") or "")
            cat = str(_doc_get(doc, "category") or "")
            plat = str(_doc_get(doc, "platform_tag") or "").lower()
            if (cat == "Resilience & Status" or "statuspage" in plat) and _is_vendor_status_host(u):
                _add(u)
            for item in (_doc_get(doc, "discovered_links", []) or []):
                href = item[0] if isinstance(item, (tuple, list)) and item else str(item)
                if status_url_re.match(href) and _is_vendor_status_host(href):
                    _add(href)

    if homepage_html:
        for m in status_url_re.finditer(homepage_html):
            cand = m.group(0)
            if _is_vendor_status_host(cand):
                _add(cand)

    # Fallback probe on status.<domain>
    _add(f"https://status.{primary_domain}")
    return origins[:3]


def _check_status_incidents(
    primary_domain: str,
    statuspage_info: dict[str, Any] | None,
    documents: list[Any] | None,
    homepage_html: str,
    timeout: float,
    ssl_ctx: ssl.SSLContext | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    checked_at = _utc_now_iso()
    origins = _discover_status_origins(primary_domain, statuspage_info, documents, homepage_html)

    for origin in origins:
        inc_url = f"{origin}/api/v2/incidents.json"
        status, body, final_url, _ = _http_request(
            inc_url,
            headers={"Accept": "application/json"},
            timeout=min(timeout, 2.2),
            max_bytes=512_000,
            ssl_ctx=ssl_ctx,
        )
        if status != 200 or not body:
            continue
        try:
            payload = json.loads(body.decode("utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(payload, dict) or not isinstance(payload.get("incidents"), list):
            continue

        details = analyse_statuspage_incidents(payload, final_url, statuspage_info=statuspage_info, now=now)
        ind = details["current_indicator"]
        c12 = details["incidents_last_12m"]
        maj = details["major_or_critical_12m"]
        mttr = details["rough_mttr_median_minutes"]
        mttr_str = (
            f"; rough median MTTR {mttr:.0f} min (from {details['mttr_sample_size']} resolved incident timestamps)"
            if mttr is not None
            else ""
        )

        if ind in ("major", "critical") or maj >= 4:
            sig_status = "alert"
        elif ind == "minor" or maj >= 1 or c12 >= 10:
            sig_status = "watch"
        elif details["total_incidents_returned"] == 0:
            sig_status = "info"
        else:
            sig_status = "clear"

        summary = (
            f"Public Statuspage API reports {c12} incident(s) in the last 12 months "
            f"({maj} major/critical, {details['incidents_last_90d']} in last 90 days; current indicator: {ind}){mttr_str}."
        )
        return _make_signal(
            "status_incidents",
            "Public Status & Incident History",
            sig_status,
            summary,
            final_url,
            checked_at,
            "high",
            details,
        )

    # Fall back to summary info if provided without incidents.json access
    if statuspage_info and statuspage_info.get("api_url"):
        ind = str(statuspage_info.get("indicator") or "unknown")
        return _make_signal(
            "status_incidents",
            "Public Status & Incident History",
            "info" if ind == "none" else "watch",
            f"Statuspage summary observed (indicator: {ind}), but 12-month incidents API could not be retrieved for MTTR analysis.",
            str(statuspage_info["api_url"]),
            checked_at,
            "medium",
            {"statuspage_info": statuspage_info, "reason": "incidents_api_unavailable"},
        )

    probed_url = origins[0] if origins else f"https://status.{primary_domain}"
    return _make_signal(
        "status_incidents",
        "Public Status & Incident History",
        "ask_vendor",
        "No public Statuspage-compatible incidents API was found; ask the supplier for 12-month uptime SLA and incident history.",
        probed_url,
        checked_at,
        "low",
        {"probed_origins": origins, "reason": "no_statuspage_api_found"},
    )


# ---------------------------------------------------------------------------
# 8. CISA ICS-CERT Advisories (OT / ICS Relevance)
# ---------------------------------------------------------------------------


def parse_ics_advisories_xml(xml_bytes: bytes) -> list[dict[str, Any]]:
    """Parse CISA ICS-CERT RSS 2.0 XML into compact advisory records."""
    if not xml_bytes:
        return []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return []
    items: list[dict[str, Any]] = []
    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        pub_raw = (item.findtext("pubDate") or "").strip()
        desc_raw = item.findtext("description") or ""
        pub_iso = ""
        if pub_raw:
            try:
                pub_iso = parsedate_to_datetime(pub_raw).date().isoformat()
            except Exception:
                pub_iso = pub_raw[:16]
        cves = sorted(set(c.upper() for c in _CVE_RE.findall(f"{title} {desc_raw}")))[:6]
        # Extract CVSS max score if mentioned in description text
        cvss_scores = [
            float(m)
            for m in re.findall(r"CVSS\s+v?3(?:\.\d)?\s+base\s+score\s+of\s+(\d+(?:\.\d)?)", desc_raw, re.IGNORECASE)
        ]
        max_cvss = max(cvss_scores) if cvss_scores else None
        if title and link:
            items.append(
                {
                    "title": title[:180],
                    "link": link,
                    "published": pub_iso,
                    "cves": cves,
                    "max_cvss": max_cvss,
                    "summary": _strip_html(desc_raw)[:240],
                }
            )
    return items


def _load_ics_advisories(timeout: float, ssl_ctx: ssl.SSLContext | None = None) -> list[dict[str, Any]] | None:
    cached = _read_cached_feed("cisa_ics_rss")
    if isinstance(cached, list):
        return cached
    status, body, _, _ = _http_request(
        CISA_ICS_FEED_URL,
        headers={"Accept": "application/rss+xml, application/xml, text/xml;q=0.9"},
        timeout=timeout,
        max_bytes=5 * 1024 * 1024,
        ssl_ctx=ssl_ctx,
    )
    if status != 200 or not body:
        return None
    parsed = parse_ics_advisories_xml(body)
    if not parsed:
        return None
    _write_cached_feed("cisa_ics_rss", parsed)
    return parsed


def match_ics_advisories(
    items: list[dict[str, Any]],
    vendor_name: str,
    primary_domain: str,
) -> list[dict[str, Any]]:
    """Match CISA ICS-CERT advisories strictly against vendor title prefixes or domain references."""
    norm_vendor, _, strong_tokens = _vendor_match_tokens(vendor_name, primary_domain)
    dom_low = (primary_domain or "").lower()
    matches: list[dict[str, Any]] = []

    for item in items:
        title = str(item.get("title", ""))
        title_norm = _normalise_entity_name(title)
        summary_low = str(item.get("summary", "")).lower()

        matched = False
        if dom_low and dom_low in summary_low:
            matched = True
        elif norm_vendor and len(norm_vendor) >= 4:
            if title_norm == norm_vendor or title_norm.startswith(norm_vendor + " "):
                matched = True
        if not matched and strong_tokens:
            for tok in strong_tokens:
                if title_norm == tok or title_norm.startswith(tok + " "):
                    matched = True
                    break
        if matched:
            matches.append(item)

    return matches


def _detect_ot_ics_context(documents: list[Any] | None, homepage_html: str) -> bool:
    if homepage_html and _OT_ICS_CONTEXT_RE.search(homepage_html[:40_000]):
        return True
    if documents:
        for doc in documents:
            txt = str(_doc_get(doc, "extracted_text", ""))
            if txt and _OT_ICS_CONTEXT_RE.search(txt[:20_000]):
                return True
    return False


def _check_ics_advisories(
    vendor_name: str,
    primary_domain: str,
    documents: list[Any] | None,
    homepage_html: str,
    timeout: float,
    ssl_ctx: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    checked_at = _utc_now_iso()
    ot_context = _detect_ot_ics_context(documents, homepage_html)
    items = _load_ics_advisories(timeout=timeout, ssl_ctx=ssl_ctx)

    if items is None:
        return _make_signal(
            "ics_advisories",
            "CISA ICS-CERT Advisories",
            "ask_vendor" if ot_context else "info",
            "CISA ICS-CERT advisories feed could not be retrieved during this pass; review the CISA ICS archive directly if the supplier provides OT/ICS products.",
            CISA_ICS_ARCHIVE_URL,
            checked_at,
            "low",
            {"ot_ics_context": ot_context, "feed_items_checked": 0, "matches": [], "reason": "feed_unavailable"},
        )

    matches = match_ics_advisories(items, vendor_name, primary_domain)
    details = {
        "ot_ics_context": ot_context,
        "feed_url": CISA_ICS_FEED_URL,
        "archive_url": CISA_ICS_ARCHIVE_URL,
        "feed_items_checked": len(items),
        "match_count": len(matches),
        "matches": matches[:6],
    }

    if matches:
        has_critical = any((m.get("max_cvss") or 0.0) >= 9.0 for m in matches)
        status = "alert" if (has_critical or len(matches) >= 3) else "watch"
        cite_url = matches[0]["link"] if len(matches) == 1 else CISA_ICS_FEED_URL
        summary = (
            f"{len(matches)} recent CISA ICS-CERT advisory/advisories matched ({matches[0]['title']}); "
            "confirm OT/ICS product versions and mitigations with the supplier."
        )
        return _make_signal(
            "ics_advisories",
            "CISA ICS-CERT Advisories",
            status,
            summary,
            cite_url,
            checked_at,
            "high",
            details,
        )

    if ot_context:
        return _make_signal(
            "ics_advisories",
            "CISA ICS-CERT Advisories",
            "info",
            f"No matches in the latest {len(items)} CISA ICS-CERT advisories, though public pages mention OT/ICS terminology; check the full CISA ICS archive for older advisories.",
            CISA_ICS_ARCHIVE_URL,
            checked_at,
            "medium",
            details,
        )

    return _make_signal(
        "ics_advisories",
        "CISA ICS-CERT Advisories",
        "clear",
        f"No matches in the latest {len(items)} CISA ICS-CERT advisories; supplier does not appear to be an OT/ICS control-system vendor.",
        CISA_ICS_FEED_URL,
        checked_at,
        "medium",
        details,
    )


# ---------------------------------------------------------------------------
# 9. Have I Been Pwned Public Breach Catalogue Wrapper
# ---------------------------------------------------------------------------


def wrap_hibp_breach_history(
    breach_history: dict[str, Any] | None,
    *,
    checked_at: str | None = None,
) -> dict[str, Any]:
    """Wrap an existing ``breach_history`` dict from ``breaches.py`` into the v3 signal contract."""
    ts = checked_at or (breach_history or {}).get("checked_at") or _utc_now_iso()
    if not breach_history:
        return _make_signal(
            "hibp_breaches",
            "Have I Been Pwned Breach Catalogue",
            "ask_vendor",
            "Have I Been Pwned public breach catalogue was not queried in this pass; run with --hibp or ask the supplier to disclose historic security breaches.",
            HIBP_CATALOGUE_URL,
            ts,
            "low",
            {
                "provider": "Have I Been Pwned",
                "provider_url": HIBP_PROVIDER_URL,
                "licence_url": HIBP_LICENCE_URL,
                "reason": "not_queried",
                "matches": [],
            },
        )

    source_url = str(breach_history.get("source_url") or HIBP_CATALOGUE_URL)
    reason = str(breach_history.get("reason") or "unknown")
    matches = list(breach_history.get("matches") or [])
    catalogue_size = breach_history.get("catalogue_size")

    details = {
        "provider": str(breach_history.get("provider") or "Have I Been Pwned"),
        "provider_url": str(breach_history.get("provider_url") or HIBP_PROVIDER_URL),
        "licence_url": str(breach_history.get("licence_url") or HIBP_LICENCE_URL),
        "domain": str(breach_history.get("domain") or ""),
        "reason": reason,
        "catalogue_size": catalogue_size,
        "http_status": breach_history.get("http_status"),
        "match_count": len(matches),
        "matches": matches,
    }

    if breach_history.get("status") == "REVIEW" and matches:
        sample = ", ".join(f"{m.get('name', 'Unknown')} ({m.get('breach_date', 'undated')})" for m in matches[:3])
        return _make_signal(
            "hibp_breaches",
            "Have I Been Pwned Breach Catalogue",
            "alert",
            f"{len(matches)} verified exact-domain breach record(s) listed in Have I Been Pwned ({sample}); confirm historical ownership, impact, and remediation with the supplier.",
            source_url,
            ts,
            "high",
            details,
        )

    if reason == "no_verified_match":
        size_note = f" ({catalogue_size:,} records checked)" if isinstance(catalogue_size, int) else ""
        return _make_signal(
            "hibp_breaches",
            "Have I Been Pwned Breach Catalogue",
            "ask_vendor",
            f"No eligible exact domain match found in the Have I Been Pwned catalogue{size_note}; public coverage is incomplete, so confirm breach history with the supplier.",
            source_url,
            ts,
            "medium",
            details,
        )

    if reason == "invalid_domain":
        msg = "Supplier domain was not eligible for exact-domain Have I Been Pwned matching; ask the supplier to disclose historic breaches."
    else:
        msg = "Have I Been Pwned public catalogue was unavailable; ask the supplier to disclose historic security breaches."
    return _make_signal(
        "hibp_breaches",
        "Have I Been Pwned Breach Catalogue",
        "ask_vendor",
        msg,
        source_url,
        ts,
        "low",
        details,
    )


# ---------------------------------------------------------------------------
# 10. Public Regulatory Enforcement Actions (EU EDPB RSS + UK ICO Portal)
# ---------------------------------------------------------------------------


def parse_edpb_rss_xml(xml_bytes: bytes) -> list[dict[str, Any]]:
    """Parse the official European Data Protection Board (EDPB) public news RSS feed."""
    if not xml_bytes:
        return []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return []
    items: list[dict[str, Any]] = []
    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        pub_raw = (item.findtext("pubDate") or "").strip()
        desc_raw = item.findtext("description") or ""
        pub_iso = ""
        if pub_raw:
            try:
                pub_iso = parsedate_to_datetime(pub_raw).date().isoformat()
            except Exception:
                pub_iso = pub_raw[:16]
        if title and link:
            items.append(
                {
                    "title": title[:200],
                    "link": link,
                    "published": pub_iso,
                    "summary": _strip_html(desc_raw)[:260],
                }
            )
    return items


def _load_edpb_feed(timeout: float, ssl_ctx: ssl.SSLContext | None = None) -> list[dict[str, Any]] | None:
    cached = _read_cached_feed("edpb_rss")
    if isinstance(cached, list):
        return cached
    status, body, _, _ = _http_request(
        EDPB_RSS_URL,
        headers={"Accept": "application/rss+xml, application/xml, text/xml;q=0.9"},
        timeout=timeout,
        max_bytes=512_000,
        ssl_ctx=ssl_ctx,
    )
    if status != 200 or not body:
        return None
    parsed = parse_edpb_rss_xml(body)
    if not parsed:
        return None
    _write_cached_feed("edpb_rss", parsed)
    return parsed


def match_regulatory_items(
    items: list[dict[str, Any]],
    vendor_name: str,
    primary_domain: str,
) -> list[dict[str, Any]]:
    """Match regulatory enforcement items strictly against vendor names/domains."""
    norm_vendor, _, strong_tokens = _vendor_match_tokens(vendor_name, primary_domain)
    dom_low = (primary_domain or "").lower()
    matches: list[dict[str, Any]] = []

    tokens_to_check = set(strong_tokens)
    if norm_vendor and len(norm_vendor) >= 4:
        tokens_to_check.add(norm_vendor)

    for item in items:
        title = str(item.get("title", ""))
        summary = str(item.get("summary", ""))
        combined = f"{title} {summary}"
        if not _REGULATORY_ACTION_RE.search(combined):
            continue
        matched = False
        if dom_low and dom_low in combined.lower():
            matched = True
        else:
            norm_title = _normalise_entity_name(title)
            for tok in tokens_to_check:
                proper = " " in tok or re.search(rf"\b{re.escape(tok[0].upper())}(?i:{re.escape(tok[1:])})\b", title)
                if proper and re.search(rf"\b{re.escape(tok)}\b", norm_title):
                    matched = True
                    break
        if matched:
            matches.append(item)

    return matches


def _check_regulatory_actions(
    vendor_name: str,
    primary_domain: str,
    documents: list[Any] | None,
    timeout: float,
    ssl_ctx: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    checked_at = _utc_now_iso()
    ico_regs: list[dict[str, Any]] = []
    if documents:
        fd_docs = [d for d in documents if hasattr(d, "usable_for_evidence") and hasattr(d, "extracted_text")]
        if fd_docs:
            ico_regs = extract_uk_ico_registrations(fd_docs)

    edpb_items = _load_edpb_feed(timeout=min(timeout, 2.2), ssl_ctx=ssl_ctx)
    edpb_matches = match_regulatory_items(edpb_items or [], vendor_name, primary_domain)

    details = {
        "edpb_feed_url": EDPB_RSS_URL,
        "edpb_items_checked": len(edpb_items) if edpb_items is not None else 0,
        "edpb_match_count": len(edpb_matches),
        "edpb_matches": edpb_matches[:5],
        "uk_ico_enforcement_url": UK_ICO_ENFORCEMENT_URL,
        "uk_ico_register_search_url": UK_ICO_REGISTER_SEARCH_URL,
        "uk_ico_registrations_cited": ico_regs,
    }

    if edpb_matches:
        top = edpb_matches[0]
        is_fine = bool(re.search(r"\b(?:fine|fined|sanction|reprimand|penalty)\b", top["title"], re.IGNORECASE))
        return _make_signal(
            "regulatory_actions",
            "Regulatory Enforcement Actions",
            "alert" if is_fine else "watch",
            f"{len(edpb_matches)} regulatory action item(s) matched in the public EU EDPB feed ({top['title']}); also verify the UK ICO enforcement register.",
            top["link"],
            checked_at,
            "medium",
            details,
        )

    ico_note = (
        f" Supplier cites UK ICO registration(s): {', '.join(r['reference'] for r in ico_regs)}."
        if ico_regs
        else ""
    )
    if edpb_items is not None:
        summary = (
            f"No direct match in the recent EU EDPB public feed ({len(edpb_items)} items checked). "
            f"The UK ICO enforcement archive requires interactive search — review the UK ICO portal and ask the supplier about any regulatory enforcement actions or reprimands.{ico_note}"
        )
        confidence = "medium"
    else:
        summary = (
            "Public regulatory feed was unavailable and the UK ICO enforcement archive requires interactive search — "
            f"check the UK ICO enforcement portal and ask the supplier about any regulatory actions.{ico_note}"
        )
        confidence = "low"

    return _make_signal(
        "regulatory_actions",
        "Regulatory Enforcement Actions",
        "ask_vendor",
        summary,
        UK_ICO_ENFORCEMENT_URL,
        checked_at,
        confidence,
        details,
    )


# ---------------------------------------------------------------------------
# Entry point: collect_intelligence(...)
# ---------------------------------------------------------------------------


def collect_intelligence(
    vendor_name: str,
    vendor_url: str,
    *,
    documents: list[Any] | None = None,
    tls_posture: dict[str, Any] | None = None,
    dns_posture: dict[str, Any] | None = None,
    statuspage_info: dict[str, Any] | None = None,
    breach_history: dict[str, Any] | None = None,
    timeout: float = 3.5,
    time_budget: float = 6.0,
) -> dict[str, Any]:
    """Gather all 10 v3 threat-intelligence signals concurrently within ``time_budget``.

    Returns the exact shared v3 JSON contract:
    ``{"score_mode": "unscored_by_default", "checked_at": ..., "signals": [...]}``.
    """
    started = time.monotonic()
    checked_at = _utc_now_iso()
    deadline = started + max(1.0, float(time_budget))
    origin_url, primary_domain, target_blocked = _normalise_target_domain(vendor_url)

    def _remaining() -> float:
        return max(0.0, deadline - time.monotonic())

    def _sub_timeout(cap: float | None = None) -> float:
        t = min(timeout, cap) if cap is not None else timeout
        return max(0.4, min(t, _remaining()))

    # If the target URL is invalid or blocked by the SSRF guard, never probe it.
    if target_blocked or not primary_domain:
        blocked_signals = [
            _make_signal(
                "kev_exposure",
                "CISA KEV Exposure",
                "ask_vendor",
                "Target URL was invalid or blocked by the SSRF guard; supply a public vendor domain to check CISA KEV.",
                CISA_KEV_URL,
                checked_at,
                "low",
                {"reason": "blocked_or_invalid_target"},
            ),
            _make_signal(
                "osv_advisories",
                "OSV & GitHub Security Advisories",
                "ask_vendor",
                "Target URL was invalid or blocked by the SSRF guard; no public advisory check performed.",
                OSV_WEB_BASE_URL,
                checked_at,
                "low",
                {"reason": "blocked_or_invalid_target"},
            ),
            _make_signal(
                "security_txt",
                "RFC 9116 security.txt",
                "ask_vendor",
                "Target URL was invalid or blocked by the SSRF guard; /.well-known/security.txt was not fetched.",
                origin_url,
                checked_at,
                "low",
                {"reason": "blocked_or_invalid_target"},
            ),
            _make_signal(
                "lookalike_domains",
                "Lookalike & Typosquat Domains",
                "ask_vendor",
                "Target URL was invalid or blocked by the SSRF guard; no lookalike domain checks performed.",
                DOH_ENDPOINT,
                checked_at,
                "low",
                {"reason": "blocked_or_invalid_target"},
            ),
            _make_signal(
                "email_security",
                "Email Security & DNSSEC",
                "ask_vendor",
                "Target URL was invalid or blocked by the SSRF guard; no email security DNS checks performed.",
                DOH_ENDPOINT,
                checked_at,
                "low",
                {"reason": "blocked_or_invalid_target"},
            ),
            _make_signal(
                "tls_hygiene",
                "TLS & Transport Hygiene",
                "ask_vendor",
                "Target URL was invalid or blocked by the SSRF guard; no TLS handshake performed.",
                origin_url,
                checked_at,
                "low",
                {"reason": "blocked_or_invalid_target"},
            ),
            _make_signal(
                "status_incidents",
                "Public Status & Incident History",
                "ask_vendor",
                "Target URL was invalid or blocked by the SSRF guard; no status page check performed.",
                origin_url,
                checked_at,
                "low",
                {"reason": "blocked_or_invalid_target"},
            ),
            _make_signal(
                "ics_advisories",
                "CISA ICS-CERT Advisories",
                "ask_vendor",
                "Target URL was invalid or blocked by the SSRF guard; no CISA ICS-CERT check performed.",
                CISA_ICS_FEED_URL,
                checked_at,
                "low",
                {"reason": "blocked_or_invalid_target"},
            ),
            wrap_hibp_breach_history(breach_history, checked_at=checked_at),
            _make_signal(
                "regulatory_actions",
                "Regulatory Enforcement Actions",
                "ask_vendor",
                "Target URL was invalid or blocked by the SSRF guard; check the UK ICO enforcement portal manually.",
                UK_ICO_ENFORCEMENT_URL,
                checked_at,
                "low",
                {"reason": "blocked_or_invalid_target"},
            ),
        ]
        return {
            "score_mode": "unscored_by_default",
            "checked_at": checked_at,
            "signals": blocked_signals,
        }

    ssl_ctx = ssl.create_default_context()
    signal_map: dict[str, dict[str, Any]] = {
        "hibp_breaches": wrap_hibp_breach_history(breach_history, checked_at=checked_at),
    }

    def _run_homepage_dependent_signals() -> dict[str, dict[str, Any]]:
        """Fetch lightweight homepage HTML once only when ``documents`` were not passed, then run dependent checks."""
        homepage_html = ""
        if documents is None and _remaining() > 1.2:
            st, body, _, _ = _http_request(
                origin_url,
                headers={"Accept": "text/html,application/xhtml+xml;q=0.9"},
                timeout=_sub_timeout(1.8),
                max_bytes=250_000,
                ssl_ctx=ssl_ctx,
            )
            if st == 200 and body:
                homepage_html = body.decode("utf-8", errors="replace")

        out: dict[str, dict[str, Any]] = {}
        sub_pool = ThreadPoolExecutor(max_workers=3)
        try:
            sub_futs = {
                sub_pool.submit(
                    _check_osv_advisories,
                    vendor_name,
                    primary_domain,
                    documents,
                    homepage_html,
                    _sub_timeout(2.5),
                    ssl_ctx,
                ): "osv_advisories",
                sub_pool.submit(
                    _check_status_incidents,
                    primary_domain,
                    statuspage_info,
                    documents,
                    homepage_html,
                    _sub_timeout(2.2),
                    ssl_ctx,
                ): "status_incidents",
                sub_pool.submit(
                    _check_ics_advisories,
                    vendor_name,
                    primary_domain,
                    documents,
                    homepage_html,
                    _sub_timeout(2.5),
                    ssl_ctx,
                ): "ics_advisories",
            }
            rem = max(0.3, _remaining())
            try:
                for fut in as_completed(sub_futs, timeout=rem):
                    sid = sub_futs[fut]
                    try:
                        out[sid] = fut.result()
                    except Exception:
                        pass
            except TimeoutError:
                pass
        finally:
            sub_pool.shutdown(wait=False, cancel_futures=True)
        return out

    pool = ThreadPoolExecutor(max_workers=8)
    try:
        futures = {
            pool.submit(
                _check_kev_exposure, vendor_name, primary_domain, documents, _sub_timeout(2.5), ssl_ctx
            ): "kev_exposure",
            pool.submit(
                _check_security_txt, primary_domain, documents, _sub_timeout(2.2), ssl_ctx
            ): "security_txt",
            pool.submit(
                _check_lookalike_domains,
                primary_domain,
                _sub_timeout(2.0),
                min(LOOKALIKE_MAX_BUDGET_SECONDS, max(0.8, _remaining() - 0.3)),
                ssl_ctx,
            ): "lookalike_domains",
            pool.submit(
                _check_email_security, primary_domain, dns_posture, _sub_timeout(2.2), ssl_ctx
            ): "email_security",
            pool.submit(
                _check_tls_hygiene, origin_url, tls_posture, _sub_timeout(2.5)
            ): "tls_hygiene",
            pool.submit(
                _check_regulatory_actions, vendor_name, primary_domain, documents, _sub_timeout(2.2), ssl_ctx
            ): "regulatory_actions",
            pool.submit(_run_homepage_dependent_signals): "_bundle",
        }

        wait_budget = max(0.5, _remaining())
        try:
            for fut in as_completed(futures, timeout=wait_budget):
                key = futures[fut]
                try:
                    res = fut.result()
                except Exception:
                    continue
                if key == "_bundle" and isinstance(res, dict):
                    signal_map.update(res)
                elif isinstance(res, dict):
                    signal_map[key] = res
        except TimeoutError:
            pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    # Fill any timed-out signals cleanly so all 10 IDs are always present in canonical order
    fallback_meta: dict[str, tuple[str, str]] = {
        "kev_exposure": ("CISA KEV Exposure", CISA_KEV_URL),
        "osv_advisories": ("OSV & GitHub Security Advisories", OSV_WEB_BASE_URL),
        "security_txt": ("RFC 9116 security.txt", f"https://{primary_domain}/.well-known/security.txt"),
        "lookalike_domains": ("Lookalike & Typosquat Domains", f"{DOH_ENDPOINT}?name={urllib.parse.quote(primary_domain)}&type=A"),
        "email_security": ("Email Security & DNSSEC", f"{DOH_ENDPOINT}?name={urllib.parse.quote('_dmarc.' + primary_domain)}&type=TXT"),
        "tls_hygiene": ("TLS & Transport Hygiene", origin_url),
        "status_incidents": ("Public Status & Incident History", f"https://status.{primary_domain}"),
        "ics_advisories": ("CISA ICS-CERT Advisories", CISA_ICS_FEED_URL),
        "hibp_breaches": ("Have I Been Pwned Breach Catalogue", HIBP_CATALOGUE_URL),
        "regulatory_actions": ("Regulatory Enforcement Actions", UK_ICO_ENFORCEMENT_URL),
    }

    ordered_signals: list[dict[str, Any]] = []
    for sid in SIGNAL_IDS:
        sig = signal_map.get(sid)
        if sig is None:
            lbl, url = fallback_meta[sid]
            sig = _make_signal(
                sid,
                lbl,
                "ask_vendor",
                f"{lbl} check did not complete within the {time_budget:.1f}s time budget; verify directly or ask the supplier.",
                url,
                checked_at,
                "low",
                {"reason": "time_budget_exceeded"},
            )
        ordered_signals.append(sig)

    return {
        "score_mode": "unscored_by_default",
        "checked_at": checked_at,
        "signals": ordered_signals,
    }
