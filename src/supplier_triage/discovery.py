"""Adventurous 100% public vendor discovery & signal extraction (stdlib only).

All probes use free, unauthenticated public endpoints with tight timeouts and
graceful fallbacks. Every finding cites the exact verified public URL fetched.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import re
import ssl
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .models import FetchedDocument


USER_AGENT = (
    "Mozilla/5.0 (compatible; SupplierRiskTriageKit/1.1; +https://github.com/CowPat101/supplier-risk-triage-kit)"
)

DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"

# High-signal subdomain prefixes to keep from Certificate Transparency logs
CT_HIGH_SIGNAL_PREFIXES: tuple[str, ...] = (
    "trust",
    "security",
    "status",
    "privacy",
    "legal",
    "compliance",
    "docs",
    "portal",
    "sso",
    "idp",
    "auth",
    "governance",
    "investors",
    "help",
    "support",
    "developer",
    "developers",
    "dpa",
    "subprocessors",
    "gdpr",
    "audit",
    "certifications",
    "bounty",
)

# Public DNS TXT verification tokens -> human-readable infrastructure signal label
# (Always presented as a DNS TXT infrastructure signal, never as a confirmed certification.)
DNS_TXT_SIGNAL_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"vanta-verification", "Vanta (DNS TXT)"),
    (r"drata-verification", "Drata (DNS TXT)"),
    (r"secureframe", "Secureframe (DNS TXT)"),
    (r"okta-verification", "Okta (DNS TXT)"),
    (r"atlassian-domain-verification", "Atlassian (DNS TXT)"),
    (r"^MS=ms\d+", "Microsoft 365 (DNS TXT)"),
    (r"google-site-verification", "Google Workspace/Search (DNS TXT)"),
    (r"apple-domain-verification", "Apple Business (DNS TXT)"),
    (r"docusign=", "DocuSign (DNS TXT)"),
    (r"stripe-verification", "Stripe (DNS TXT)"),
    (r"hubspot-developer-verification|hubspot-domain-verification", "HubSpot (DNS TXT)"),
    (r"ZOOM_verify", "Zoom (DNS TXT)"),
    (r"openai-domain-verification", "OpenAI (DNS TXT)"),
    (r"anthropic-domain-verification", "Anthropic (DNS TXT)"),
    (r"slack-domain-verification", "Slack (DNS TXT)"),
    (r"cloudflare-verify", "Cloudflare (DNS TXT)"),
    (r"status-page-domain-verification", "Atlassian Statuspage (DNS TXT)"),
    (r"1password-site-verification", "1Password (DNS TXT)"),
    (r"have-i-been-pwned-verification", "HIBP Monitoring (DNS TXT)"),
)

# Curated generic catalogue of common cloud, AI/LLM, data, and SaaS subprocessors
# (name, category: "ai" | "cloud" | "data" | "security" | "saas", regex)
SUBPROCESSOR_CATALOGUE: tuple[tuple[str, str, str], ...] = (
    # AI / LLM providers
    ("OpenAI", "ai", r"\bopenai\b"),
    ("Anthropic", "ai", r"\banthropic\b"),
    ("Google Vertex AI / Gemini", "ai", r"\b(?:vertex\s+ai|google\s+gemini|gemini\s+api)\b"),
    ("Cohere", "ai", r"\bcohere\b"),
    ("Mistral AI", "ai", r"\bmistral\b"),
    ("Groq", "ai", r"\bgroq\b"),
    ("Together AI", "ai", r"\btogether\s+ai\b"),
    ("Hugging Face", "ai", r"\bhugging\s*face\b"),
    ("AWS Bedrock", "ai", r"\b(?:aws|amazon)\s+bedrock\b"),
    ("Azure OpenAI", "ai", r"\bazure\s+openai\b"),
    # Cloud & CDN infrastructure
    ("Amazon Web Services (AWS)", "cloud", r"\b(?:amazon\s+web\s+services|aws)\b"),
    ("Google Cloud Platform (GCP)", "cloud", r"\b(?:google\s+cloud|gcp|google\s+llc)\b"),
    ("Microsoft Azure", "cloud", r"\b(?:microsoft\s+azure|azure)\b"),
    ("Cloudflare", "cloud", r"\bcloudflare\b"),
    ("Fastly", "cloud", r"\bfastly\b"),
    ("Vercel", "cloud", r"\bvercel\b"),
    ("Netlify", "cloud", r"\bnetlify\b"),
    ("Hetzner", "cloud", r"\bhetzner\b"),
    ("DigitalOcean", "cloud", r"\bdigitalocean\b"),
    ("Fly.io", "cloud", r"\bfly\.io\b"),
    ("Heroku", "cloud", r"\bheroku\b"),
    ("Bunny.net", "cloud", r"\bbunny(?:\.net|cdn)\b"),
    # Data, DB & observability
    ("Snowflake", "data", r"\bsnowflake\b"),
    ("MongoDB", "data", r"\bmongodb\b"),
    ("Supabase", "data", r"\bsupabase\b"),
    ("PlanetScale", "data", r"\bplanetscale\b"),
    ("Neon", "data", r"\bneon\s+(?:inc|tech|database)\b"),
    ("Datadog", "data", r"\bdatadog\b"),
    ("Sentry", "data", r"\bsentry\b"),
    ("PostHog", "data", r"\bposthog\b"),
    ("Segment", "data", r"\bsegment\.io|\btwilio\s+segment\b"),
    ("Mixpanel", "data", r"\bmixpanel\b"),
    ("Elastic", "data", r"\belasticsearch|elastic\s+cloud\b"),
    # Identity, payments & comms
    ("Stripe", "saas", r"\bstripe\b"),
    ("Paddle", "saas", r"\bpaddle\.com|\bpaddle\s+(?:inc|ltd)\b"),
    ("Auth0", "security", r"\bauth0\b"),
    ("Okta", "security", r"\bokta\b"),
    ("WorkOS", "security", r"\bworkos\b"),
    ("Clerk", "security", r"\bclerk\.com|\bclerk\s+inc\b"),
    ("SendGrid", "saas", r"\bsendgrid\b"),
    ("Postmark", "saas", r"\bpostmark\b"),
    ("Resend", "saas", r"\bresend\b"),
    ("Mailgun", "saas", r"\bmailgun\b"),
    ("Twilio", "saas", r"\btwilio\b"),
    ("Intercom", "saas", r"\bintercom\b"),
    ("Zendesk", "saas", r"\bzendesk\b"),
    ("HubSpot", "saas", r"\bhubspot\b"),
    ("Salesforce", "saas", r"\bsalesforce\b"),
    ("Functional Software (Sentry)", "data", r"\bfunctional\s+software\b"),
)

BUG_BOUNTY_DOMAINS: tuple[tuple[str, str], ...] = (
    ("hackerone.com", "HackerOne"),
    ("bugcrowd.com", "Bugcrowd"),
    ("intigriti.com", "Intigriti"),
    ("yeswehack.com", "YesWeHack"),
    ("immunefi.com", "Immunefi"),
)

GITHUB_NON_ORG_PATHS: frozenset[str] = frozenset(
    {
        "features",
        "enterprise",
        "pricing",
        "login",
        "signup",
        "join",
        "about",
        "contact",
        "topics",
        "explore",
        "marketplace",
        "orgs",
        "sponsors",
        "security",
        "site",
        "solutions",
        "resources",
        "customer-stories",
        "readme",
        "collections",
        "events",
        "trending",
        "notifications",
        "settings",
        "issues",
        "pulls",
    }
)


def _now_london_str() -> str:
    try:
        from zoneinfo import ZoneInfo

        return datetime.now(ZoneInfo("Europe/London")).strftime("%Y-%m-%d %H:%M %Z")
    except Exception:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


_REAL_URLOPEN = urllib.request.urlopen


def _http_get_bytes(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 3.0,
    max_bytes: int = 512_000,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[int | None, bytes, str]:
    """Minimal safe stdlib GET returning (status_code, body_bytes, final_url)."""
    from .collector import _PublicOnlyRedirectHandler, ssrf_block_reason

    if ssrf_block_reason(url):
        return None, b"", url
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    ctx = ssl_ctx or ssl.create_default_context()
    try:
        if urllib.request.urlopen is _REAL_URLOPEN:
            # urlopen(context=...) builds a fresh opener, so the redirect guard must be attached here.
            opener = urllib.request.build_opener(
                _PublicOnlyRedirectHandler(), urllib.request.HTTPSHandler(context=ctx)
            )
            opened = opener.open(req, timeout=timeout)
        else:
            opened = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        with opened as resp:
            status = getattr(resp, "status", 200)
            final_url = resp.geturl() or url
            if ssrf_block_reason(final_url):
                return None, b"", url
            raw = resp.read(max_bytes)
            return status, raw, final_url
    except urllib.error.HTTPError as e:
        return e.code, b"", url
    except Exception:
        return None, b"", url


# ---------------------------------------------------------------------------
# 1. Public DNS / Email & Identity Posture via Cloudflare DoH
# ---------------------------------------------------------------------------


def _query_doh(name: str, rrtype: str, timeout: float, ssl_ctx: ssl.SSLContext | None = None) -> list[str]:
    url = f"{DOH_ENDPOINT}?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rrtype)}"
    status, raw, _ = _http_get_bytes(
        url,
        headers={"Accept": "application/dns-json"},
        timeout=timeout,
        max_bytes=128_000,
        ssl_ctx=ssl_ctx,
    )
    if status != 200 or not raw:
        return []
    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return []
    answers = payload.get("Answer") or []
    out: list[str] = []
    for ans in answers:
        data = str(ans.get("data", "")).strip()
        if data:
            # Strip outer TXT quotes and join multi-string chunks
            cleaned = re.sub(r'"\s+"', "", data).strip('"')
            out.append(cleaned)
    return out


def parse_dns_posture(
    domain: str,
    txt_records: list[str],
    dmarc_records: list[str],
    caa_records: list[str],
    mx_records: list[str],
) -> dict[str, Any]:
    """Pure parser for DNS TXT, DMARC, CAA, and MX records."""
    spf_record = next((r for r in txt_records if r.lower().startswith("v=spf1")), "")
    spf_policy = "missing"
    if spf_record:
        if re.search(r"(?:^|\s)-all(?:\s|$)", spf_record):
            spf_policy = "hardfail (-all)"
        elif re.search(r"(?:^|\s)~all(?:\s|$)", spf_record):
            spf_policy = "softfail (~all)"
        elif re.search(r"(?:^|\s)\?all(?:\s|$)", spf_record):
            spf_policy = "neutral (?all)"
        else:
            spf_policy = "present"

    dmarc_record = next((r for r in dmarc_records if "v=dmarc1" in r.lower()), "")
    dmarc_policy = "missing"
    dmarc_rua = False
    if dmarc_record:
        m = re.search(r"\bp=(reject|quarantine|none)\b", dmarc_record, re.IGNORECASE)
        dmarc_policy = m.group(1).lower() if m else "present"
        dmarc_rua = bool(re.search(r"\brua=", dmarc_record, re.IGNORECASE))

    caa_issuers: list[str] = []
    for rec in caa_records:
        # Format from Cloudflare DoH: e.g. '0 issue "letsencrypt.org"' or hex/text
        m = re.search(r'issue(?:wild)?\s+"?([a-z0-9.-]+)"?', rec, re.IGNORECASE)
        if m:
            issuer = m.group(1).lower()
            if issuer not in caa_issuers:
                caa_issuers.append(issuer)
        elif rec and rec not in caa_issuers:
            caa_issuers.append(rec[:60])

    mx_hosts: list[str] = []
    for rec in mx_records:
        parts = rec.split()
        host = (parts[-1] if parts else rec).rstrip(".").lower()
        if host and host not in mx_hosts:
            mx_hosts.append(host)

    txt_signals: list[str] = []
    for rec in txt_records:
        for pat, label in DNS_TXT_SIGNAL_PATTERNS:
            if re.search(pat, rec, re.IGNORECASE) and label not in txt_signals:
                txt_signals.append(label)

    return {
        "domain": domain,
        "spf_present": bool(spf_record),
        "spf_policy": spf_policy,
        "dmarc_present": bool(dmarc_record),
        "dmarc_policy": dmarc_policy,
        "dmarc_reporting": dmarc_rua,
        "caa_present": bool(caa_records),
        "caa_issuers": caa_issuers[:6],
        "mx_hosts": mx_hosts[:5],
        "txt_signals": txt_signals[:10],
        "source_url": f"{DOH_ENDPOINT}?name={urllib.parse.quote(domain)}&type=TXT",
        "dmarc_source_url": f"{DOH_ENDPOINT}?name={urllib.parse.quote('_dmarc.' + domain)}&type=TXT",
    }


def inspect_dns_posture(
    domain: str,
    timeout: float = 2.5,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[dict[str, Any], FetchedDocument | None]:
    """Query Cloudflare DoH concurrently for TXT, _dmarc, CAA, and MX records."""
    if not domain or "." not in domain:
        return {}, None
    ctx = ssl_ctx or ssl.create_default_context()
    pool = ThreadPoolExecutor(max_workers=4)
    try:
        f_txt = pool.submit(_query_doh, domain, "TXT", timeout, ctx)
        f_dmarc = pool.submit(_query_doh, f"_dmarc.{domain}", "TXT", timeout, ctx)
        f_caa = pool.submit(_query_doh, domain, "CAA", timeout, ctx)
        f_mx = pool.submit(_query_doh, domain, "MX", timeout, ctx)
        txt = f_txt.result(timeout=timeout + 0.5)
        dmarc = f_dmarc.result(timeout=timeout + 0.5)
        caa = f_caa.result(timeout=timeout + 0.5)
        mx = f_mx.result(timeout=timeout + 0.5)
    except Exception:
        txt, dmarc, caa, mx = [], [], [], []
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    if not any((txt, dmarc, caa, mx)):
        return {}, None

    posture = parse_dns_posture(domain, txt, dmarc, caa, mx)
    lines = [
        f"Live DNS-over-HTTPS (Cloudflare DoH) security posture for {domain}:",
        f"DMARC policy: {posture['dmarc_policy']}"
        + (" (with RUA reporting)" if posture["dmarc_reporting"] else ""),
        f"SPF record: {posture['spf_policy']}",
        f"CAA record: {'present (' + ', '.join(posture['caa_issuers']) + ')' if posture['caa_present'] else 'not published'}",
    ]
    if posture["mx_hosts"]:
        lines.append(f"MX hosts: {', '.join(posture['mx_hosts'][:3])}")
    if posture["txt_signals"]:
        lines.append(
            "Public DNS TXT infrastructure signals (indicative only, not confirmed certifications): "
            + ", ".join(posture["txt_signals"])
        )
    text = "\n".join(lines)

    doc = FetchedDocument(
        requested_url=posture["source_url"],
        final_url=posture["source_url"],
        http_status=200,
        outcome="ok",
        category="Trust & Security",
        content_type="application/dns-json",
        title=f"Live DNS Security Posture ({domain})",
        extracted_text=text,
        char_count=len(text),
        note=(
            f"DMARC: {posture['dmarc_policy']} · SPF: {posture['spf_policy']} · "
            f"CAA: {'Yes' if posture['caa_present'] else 'No'}"
        ),
        fetched_at_london=_now_london_str(),
        discovery_source="dns_doh",
    )
    return posture, doc


# ---------------------------------------------------------------------------
# 2. Certificate Transparency Subdomain Discovery (CertSpotter primary, crt.sh fallback)
# ---------------------------------------------------------------------------


def filter_ct_subdomains(dns_names: list[str], primary_domain: str, limit: int = 8) -> list[str]:
    """Filter raw CT log DNS names down to high-signal security/compliance/governance subdomains."""
    dom = primary_domain.lower().strip(".")
    suffix = "." + dom
    scored: dict[str, int] = {}
    prefix_rank = {p: len(CT_HIGH_SIGNAL_PREFIXES) - idx for idx, p in enumerate(CT_HIGH_SIGNAL_PREFIXES)}

    for raw in dns_names:
        name = raw.strip().lower().lstrip("*.").rstrip(".")
        if not name or name == dom or name == f"www.{dom}" or not name.endswith(suffix):
            continue
        left = name[: -len(suffix)]
        # Keep only direct subdomains (single label) to avoid noisy staging/ephemeral hashes
        if "." in left or not re.fullmatch(r"[a-z0-9-]{2,32}", left):
            continue
        score = 0
        for pfx, rk in prefix_rank.items():
            if left == pfx:
                score = max(score, 100 + rk)
            elif left.startswith(f"{pfx}-") or left.endswith(f"-{pfx}"):
                score = max(score, 60 + rk)
        if score > 0:
            scored[name] = max(scored.get(name, 0), score)

    ranked = sorted(scored.items(), key=lambda kv: (-kv[1], kv[0]))
    return [host for host, _ in ranked[:limit]]


def discover_ct_subdomains(
    primary_domain: str,
    timeout: float = 3.0,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[list[str], str]:
    """Discover high-signal subdomains from public Certificate Transparency logs.

    Uses CertSpotter public API first (fast, reliable) with crt.sh JSON as fallback.
    Returns (hostnames, source_label).
    """
    if not primary_domain or "." not in primary_domain:
        return [], ""
    ctx = ssl_ctx or ssl.create_default_context()

    # Primary: CertSpotter public CT issuances API
    cs_url = (
        f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(primary_domain)}"
        "&include_subdomains=true&expand=dns_names"
    )
    status, raw, _ = _http_get_bytes(
        cs_url,
        headers={"Accept": "application/json"},
        timeout=min(timeout, 2.8),
        max_bytes=400_000,
        ssl_ctx=ctx,
    )
    if status == 200 and raw:
        try:
            items = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(items, list):
                names: list[str] = []
                for item in items:
                    dns_list = item.get("dns_names") if isinstance(item, dict) else None
                    if isinstance(dns_list, list):
                        names.extend(str(n) for n in dns_list)
                filtered = filter_ct_subdomains(names, primary_domain)
                if filtered:
                    return filtered, "certspotter"
        except Exception:
            pass

    # Fallback: crt.sh JSON API
    crt_url = f"https://crt.sh/?q=%25.{urllib.parse.quote(primary_domain)}&output=json"
    status, raw, _ = _http_get_bytes(
        crt_url,
        headers={"Accept": "application/json"},
        timeout=min(timeout, 3.0),
        max_bytes=500_000,
        ssl_ctx=ctx,
    )
    if status == 200 and raw:
        try:
            items = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(items, list):
                names = []
                for item in items:
                    nv = item.get("name_value", "") if isinstance(item, dict) else ""
                    if nv:
                        names.extend(str(nv).splitlines())
                filtered = filter_ct_subdomains(names, primary_domain)
                if filtered:
                    return filtered, "crt.sh"
        except Exception:
            pass

    return [], ""


# ---------------------------------------------------------------------------
# 3. Statuspage JSON API & Live Incident History
# ---------------------------------------------------------------------------


def parse_statuspage_payloads(
    summary_payload: dict[str, Any],
    incidents_payload: dict[str, Any] | None,
    summary_url: str,
) -> dict[str, Any]:
    """Pure parser for Atlassian Statuspage.io /api/v2/summary.json & incidents.json."""
    page = summary_payload.get("page") if isinstance(summary_payload, dict) else {}
    status_obj = summary_payload.get("status") if isinstance(summary_payload, dict) else {}
    components = summary_payload.get("components") if isinstance(summary_payload, dict) else []
    incidents = []
    if isinstance(incidents_payload, dict) and isinstance(incidents_payload.get("incidents"), list):
        incidents = incidents_payload["incidents"]
    elif isinstance(summary_payload, dict) and isinstance(summary_payload.get("incidents"), list):
        incidents = summary_payload["incidents"]

    now = datetime.now(timezone.utc)
    recent_90d = 0
    latest_inc: dict[str, str] | None = None
    for inc in incidents:
        if not isinstance(inc, dict):
            continue
        created = str(inc.get("created_at") or inc.get("started_at") or "")
        if latest_inc is None and inc.get("name"):
            latest_inc = {
                "name": str(inc.get("name", ""))[:120],
                "status": str(inc.get("status", "")),
                "impact": str(inc.get("impact", "")),
                "date": created[:10],
            }
        if created:
            try:
                dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                if (now - dt).days <= 90:
                    recent_90d += 1
            except Exception:
                pass

    return {
        "page_name": str((page or {}).get("name", "")),
        "page_url": str((page or {}).get("url", "")),
        "indicator": str((status_obj or {}).get("indicator", "unknown")),
        "description": str((status_obj or {}).get("description", "")),
        "component_count": len(components) if isinstance(components, list) else 0,
        "total_incidents_listed": len(incidents),
        "incidents_last_90d": recent_90d,
        "latest_incident": latest_inc,
        "api_url": summary_url,
    }


def probe_statuspage_api(
    status_url: str,
    timeout: float = 2.5,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[dict[str, Any], FetchedDocument | None]:
    """Probe Statuspage-compatible /api/v2/summary.json and /api/v2/incidents.json."""
    parsed = urllib.parse.urlparse(status_url)
    if not parsed.scheme or not parsed.netloc:
        return {}, None
    origin = f"{parsed.scheme}://{parsed.netloc}"
    summary_url = f"{origin}/api/v2/summary.json"
    incidents_url = f"{origin}/api/v2/incidents.json"
    ctx = ssl_ctx or ssl.create_default_context()

    status, raw, final_url = _http_get_bytes(
        summary_url,
        headers={"Accept": "application/json"},
        timeout=timeout,
        max_bytes=256_000,
        ssl_ctx=ctx,
    )
    if status != 200 or not raw:
        return {}, None
    try:
        summary_payload = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return {}, None
    if not isinstance(summary_payload, dict) or ("status" not in summary_payload and "page" not in summary_payload):
        return {}, None

    inc_payload = None
    inc_status, inc_raw, _ = _http_get_bytes(
        incidents_url,
        headers={"Accept": "application/json"},
        timeout=min(timeout, 2.0),
        max_bytes=256_000,
        ssl_ctx=ctx,
    )
    if inc_status == 200 and inc_raw:
        try:
            inc_payload = json.loads(inc_raw.decode("utf-8", errors="replace"))
        except Exception:
            inc_payload = None

    info = parse_statuspage_payloads(summary_payload, inc_payload, final_url)
    lines = [
        f"Live Statuspage API v2 verification ({info['page_name'] or parsed.netloc}):",
        f"Current operational status: {info['description'] or info['indicator']} (indicator: {info['indicator']}).",
        f"Monitored components: {info['component_count']}. Public incident history entries: {info['total_incidents_listed']} ({info['incidents_last_90d']} in the last 90 days).",
    ]
    if info["latest_incident"]:
        li = info["latest_incident"]
        lines.append(
            f"Latest public incident ({li['date']}): {li['name']} [impact: {li['impact']}, status: {li['status']}]."
        )
    text = "\n".join(lines)
    doc = FetchedDocument(
        requested_url=summary_url,
        final_url=final_url,
        http_status=200,
        outcome="ok",
        category="Resilience & Status",
        content_type="application/json",
        title=f"Live Statuspage API ({info['page_name'] or parsed.netloc})",
        extracted_text=text,
        char_count=len(text),
        note=f"{info['description'] or info['indicator']} · {info['incidents_last_90d']} incident(s) in last 90d",
        fetched_at_london=_now_london_str(),
        platform_tag="Statuspage API v2",
        discovery_source="statuspage_api",
    )
    return info, doc


# ---------------------------------------------------------------------------
# 4. UK Companies House Public Entity Verification
# ---------------------------------------------------------------------------

UK_COMPANY_NUMBER_RE = re.compile(
    r"\b(?:"
    r"(?:company|registered|registration)\s+(?:no\.?|number|reg\.?|id)"
    r"|registered\s+in\s+(?:england(?:\s+(?:and|&)\s+wales)?|scotland|northern\s+ireland|the\s+uk)[^\n]{0,35}?(?:no\.?|number)"
    r")\s*[:#]?\s*((?:SC|NI|OC|SO|NC|LP|SL)\d{6}|\d{8})\b",
    re.IGNORECASE,
)


def extract_uk_company_numbers(documents: list[FetchedDocument]) -> list[dict[str, str]]:
    """Extract unique UK Companies House registration numbers from fetched public pages."""
    found: dict[str, dict[str, str]] = {}
    for doc in documents:
        if not doc.usable_for_evidence or not doc.extracted_text:
            continue
        for m in UK_COMPANY_NUMBER_RE.finditer(doc.extracted_text):
            num = m.group(1).upper()
            # Reject obvious non-company numeric strings like 00000000
            if num == "00000000":
                continue
            if num not in found:
                found[num] = {
                    "company_number": num,
                    "found_on_url": doc.final_url or doc.requested_url,
                    "companies_house_url": f"https://find-and-update.company-information.service.gov.uk/company/{num}",
                }
            if len(found) >= 2:
                return list(found.values())
    return list(found.values())


def parse_companies_house_html(html_text: str, company_number: str, url: str, found_on_url: str) -> dict[str, Any]:
    """Pure parser for GOV.UK Companies House public company profile HTML."""
    h1_m = re.search(r"<h1[^>]*>(.*?)</h1>", html_text, re.IGNORECASE | re.DOTALL)
    name = re.sub(r"<[^>]+>", "", h1_m.group(1)).strip() if h1_m else ""
    name = " ".join(name.split())

    status_m = re.search(r'id="company-status"[^>]*>([^<]+)<', html_text, re.IGNORECASE)
    status = " ".join(status_m.group(1).split()) if status_m else ""

    incorp_m = re.search(r'id="company-creation-date"[^>]*>([^<]+)<', html_text, re.IGNORECASE)
    incorporated = " ".join(incorp_m.group(1).split()) if incorp_m else ""

    ctype_m = re.search(r'id="company-type"[^>]*>([^<]+)<', html_text, re.IGNORECASE)
    company_type = " ".join(ctype_m.group(1).split()) if ctype_m else ""

    accounts_overdue = bool(
        re.search(r"accounts\s+overdue|next\s+accounts[^<]{0,80}overdue", html_text, re.IGNORECASE)
    )
    confirmation_overdue = bool(
        re.search(r"confirmation\s+statement\s+overdue|confirmation\s+statement[^<]{0,80}overdue", html_text, re.IGNORECASE)
    )

    return {
        "company_number": company_number,
        "company_name": name,
        "company_status": status,
        "company_type": company_type,
        "incorporated_on": incorporated,
        "accounts_overdue": accounts_overdue,
        "confirmation_overdue": confirmation_overdue,
        "companies_house_url": url,
        "found_on_url": found_on_url,
    }


def fetch_companies_house_entity(
    company_number: str,
    found_on_url: str,
    timeout: float = 3.5,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[dict[str, Any], FetchedDocument | None]:
    """Live-fetch public UK Companies House profile for an extracted company number."""
    url = f"https://find-and-update.company-information.service.gov.uk/company/{company_number}"
    status, raw, final_url = _http_get_bytes(url, timeout=timeout, max_bytes=300_000, ssl_ctx=ssl_ctx)
    if status != 200 or not raw:
        return {}, None
    html_text = raw.decode("utf-8", errors="replace")
    entity = parse_companies_house_html(html_text, company_number, final_url, found_on_url)
    if not entity.get("company_name") and not entity.get("company_status"):
        return {}, None

    flags = []
    if entity["accounts_overdue"]:
        flags.append("ACCOUNTS OVERDUE")
    if entity["confirmation_overdue"]:
        flags.append("CONFIRMATION STATEMENT OVERDUE")
    flag_str = f" · Flags: {', '.join(flags)}" if flags else " · No overdue filings flagged"
    text = (
        f"UK Companies House public entity verification ({company_number}): "
        f"{entity['company_name'] or 'Unknown entity'} — Status: {entity['company_status'] or 'Unknown'}"
        + (f", Incorporated: {entity['incorporated_on']}" if entity["incorporated_on"] else "")
        + (f", Type: {entity['company_type']}" if entity["company_type"] else "")
        + flag_str
        + f". Cited on {found_on_url}."
    )
    doc = FetchedDocument(
        requested_url=url,
        final_url=final_url,
        http_status=200,
        outcome="ok",
        category="Privacy & DPA",
        content_type="text/html",
        title=f"UK Companies House — {entity['company_name'] or company_number}",
        extracted_text=text,
        char_count=len(text),
        note=f"{entity['company_status'] or 'Verified'} ({company_number}){flag_str}",
        fetched_at_london=_now_london_str(),
        platform_tag=f"UK Companies House ({company_number})",
        discovery_source="companies_house",
    )
    return entity, doc


# ---------------------------------------------------------------------------
# 5. Public GitHub Security Policy (raw.githubusercontent.com) & Bug-Bounty Links
# ---------------------------------------------------------------------------


def extract_github_targets(documents: list[FetchedDocument]) -> list[tuple[str, str | None]]:
    """Extract (org, optional_repo) pairs linked from the vendor's public pages."""
    targets: list[tuple[str, str | None]] = []
    seen: set[tuple[str, str | None]] = set()
    gh_re = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)(?:/([A-Za-z0-9_.-]+))?")

    def _add(org: str, repo: str | None) -> None:
        org_l = org.lower()
        if org_l in GITHUB_NON_ORG_PATHS or len(org_l) < 2:
            return
        if repo and repo.lower() in ("issues", "pulls", "discussions", "security", "sponsors", "releases"):
            repo = None
        key = (org, repo)
        if key not in seen:
            seen.add(key)
            targets.append(key)

    for doc in documents:
        if not doc.usable_for_evidence:
            continue
        for href, _, _ in doc.discovered_links:
            m = gh_re.match(href.strip())
            if m:
                _add(m.group(1), m.group(2))
            if len(targets) >= 4:
                return targets
    return targets


def fetch_github_security_policy(
    targets: list[tuple[str, str | None]],
    timeout: float = 2.5,
    ssl_ctx: ssl.SSLContext | None = None,
) -> FetchedDocument | None:
    """Fetch public SECURITY.md via raw.githubusercontent.com (avoids api.github.com 403 rate limits)."""
    candidates: list[str] = []
    seen_cands: set[str] = set()

    def _push(u: str) -> None:
        if u not in seen_cands:
            seen_cands.add(u)
            candidates.append(u)

    for org, repo in targets[:2]:
        _push(f"https://raw.githubusercontent.com/{org}/.github/main/SECURITY.md")
        _push(f"https://raw.githubusercontent.com/{org}/.github/master/SECURITY.md")
        if repo:
            _push(f"https://raw.githubusercontent.com/{org}/{repo}/main/SECURITY.md")
            _push(f"https://raw.githubusercontent.com/{org}/{repo}/master/SECURITY.md")

    ctx = ssl_ctx or ssl.create_default_context()
    for url in candidates[:6]:
        status, raw, final_url = _http_get_bytes(url, timeout=min(timeout, 2.0), max_bytes=100_000, ssl_ctx=ctx)
        if status == 200 and raw:
            text = raw.decode("utf-8", errors="replace").strip()
            if len(text) >= 40:
                return FetchedDocument(
                    requested_url=url,
                    final_url=final_url,
                    http_status=200,
                    outcome="ok",
                    category="Vulnerability & Advisories",
                    content_type="text/markdown",
                    title="GitHub Security Policy (SECURITY.md)",
                    extracted_text=text,
                    char_count=len(text),
                    note="Public GitHub SECURITY.md vulnerability disclosure policy fetched.",
                    fetched_at_london=_now_london_str(),
                    platform_tag="GitHub SECURITY.md",
                    discovery_source="github_security_md",
                )
    return None


def extract_bug_bounty_links(documents: list[FetchedDocument]) -> list[dict[str, str]]:
    """Extract verified public bug-bounty programme URLs from fetched docs and links."""
    found: dict[str, dict[str, str]] = {}
    url_re = re.compile(r"https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=-]+")

    def _check_url(u: str, found_on: str) -> None:
        u_clean = u.rstrip(").,;]>'\"")
        parsed = urllib.parse.urlparse(u_clean)
        host = parsed.netloc.lower().removeprefix("www.")
        for dom, label in BUG_BOUNTY_DOMAINS:
            if host == dom or host.endswith("." + dom):
                if len(parsed.path.strip("/")) >= 2 and u_clean not in found:
                    found[u_clean] = {
                        "platform": label,
                        "url": u_clean,
                        "found_on_url": found_on,
                    }

    for doc in documents:
        if not doc.usable_for_evidence:
            continue
        src = doc.final_url or doc.requested_url
        for href, _, _ in doc.discovered_links:
            _check_url(href, src)
        if doc.extracted_text:
            for m in url_re.finditer(doc.extracted_text):
                _check_url(m.group(0), src)
    return list(found.values())


# ---------------------------------------------------------------------------
# 6. Named Subprocessor Entity Extraction
# ---------------------------------------------------------------------------


def extract_named_subprocessors(documents: list[FetchedDocument]) -> dict[str, Any]:
    """Extract named cloud, AI/LLM, data, and SaaS subprocessors from public subprocessor docs."""
    sub_docs = [
        d
        for d in documents
        if d.usable_for_evidence
        and d.extracted_text
        and (
            d.category == "Subprocessors"
            or re.search(r"sub[s-]?processor", f"{d.final_url} {d.title}", re.IGNORECASE)
        )
    ]
    if not sub_docs:
        return {"all": [], "ai": [], "infrastructure": [], "source_urls": []}

    matched: dict[str, dict[str, str]] = {}
    source_urls: list[str] = []
    for doc in sub_docs:
        url = doc.final_url or doc.requested_url
        doc_matched = False
        for name, cat, pat in SUBPROCESSOR_CATALOGUE:
            if name in matched:
                continue
            if re.search(pat, doc.extracted_text, re.IGNORECASE):
                matched[name] = {"name": name, "category": cat, "source_url": url}
                doc_matched = True
        if doc_matched and url not in source_urls:
            source_urls.append(url)

    all_items = list(matched.values())
    ai_items = [x for x in all_items if x["category"] == "ai"]
    infra_items = [x for x in all_items if x["category"] != "ai"]
    return {
        "all": all_items,
        "ai": ai_items,
        "infrastructure": infra_items,
        "source_urls": source_urls[:4],
    }


# ---------------------------------------------------------------------------
# 7. Policy Freshness / Staleness Date Extraction
# ---------------------------------------------------------------------------

MONTH_NAMES = {
    "january": 1, "jan": 1,
    "february": 2, "feb": 2,
    "march": 3, "mar": 3,
    "april": 4, "apr": 4,
    "may": 5,
    "june": 6, "jun": 6,
    "july": 7, "jul": 7,
    "august": 8, "aug": 8,
    "september": 9, "sep": 9, "sept": 9,
    "october": 10, "oct": 10,
    "november": 11, "nov": 11,
    "december": 12, "dec": 12,
}

POLICY_DATE_CUE_RE = re.compile(
    r"(?:last\s+(?:updated|revised|modified)|effective\s+(?:date|as\s+of)|updated\s+on|revised\s+on|date\s+of\s+last\s+revision)"
    r"\s*[:\-–—]?\s*"
    r"(?:"
    r"(?P<iso>20\d{2}-\d{2}-\d{2})"
    r"|(?P<dmy_d>\d{1,2})(?:st|nd|rd|th)?\s+(?P<dmy_m>[A-Za-z]{3,9}),?\s+(?P<dmy_y>20\d{2})"
    r"|(?P<mdy_m>[A-Za-z]{3,9})\s+(?P<mdy_d>\d{1,2})(?:st|nd|rd|th)?,?\s+(?P<mdy_y>20\d{2})"
    r"|(?P<my_m>[A-Za-z]{3,9}),?\s+(?P<my_y>20\d{2})"
    r")",
    re.IGNORECASE,
)


def parse_policy_date_from_text(text: str, now: datetime | None = None) -> dict[str, Any] | None:
    """Extract the most recent explicit 'Last updated' / 'Effective date' from policy text."""
    if not text:
        return None
    ref_now = now or datetime.now(timezone.utc)
    # Only inspect the first 4,000 chars and last 1,500 chars where headers/footers live
    sample = text[:4000] + ("\n" + text[-1500:] if len(text) > 4000 else "")

    best_dt: datetime | None = None
    best_raw = ""
    for m in POLICY_DATE_CUE_RE.finditer(sample):
        dt: datetime | None = None
        if m.group("iso"):
            try:
                dt = datetime.strptime(m.group("iso"), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        elif m.group("dmy_y"):
            mon = MONTH_NAMES.get(m.group("dmy_m").lower())
            if mon:
                try:
                    dt = datetime(int(m.group("dmy_y")), mon, int(m.group("dmy_d")), tzinfo=timezone.utc)
                except ValueError:
                    continue
        elif m.group("mdy_y"):
            mon = MONTH_NAMES.get(m.group("mdy_m").lower())
            if mon:
                try:
                    dt = datetime(int(m.group("mdy_y")), mon, int(m.group("mdy_d")), tzinfo=timezone.utc)
                except ValueError:
                    continue
        elif m.group("my_y"):
            mon = MONTH_NAMES.get(m.group("my_m").lower())
            if mon:
                try:
                    dt = datetime(int(m.group("my_y")), mon, 1, tzinfo=timezone.utc)
                except ValueError:
                    continue
        if dt and dt <= ref_now.replace(year=ref_now.year + 1):
            if best_dt is None or dt > best_dt:
                best_dt = dt
                best_raw = m.group(0).strip()

    if best_dt is None:
        return None

    age_months = max(0, (ref_now.year - best_dt.year) * 12 + (ref_now.month - best_dt.month))
    return {
        "date_iso": best_dt.strftime("%Y-%m-%d"),
        "matched_text": best_raw[:80],
        "age_months": age_months,
        "stale": age_months > 24,
    }


def extract_policy_freshness(
    documents: list[FetchedDocument],
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Extract policy freshness dates from Privacy, DPA, Security, Subprocessors, and Governance docs."""
    results: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for doc in documents:
        if not doc.usable_for_evidence or not doc.extracted_text:
            continue
        if doc.discovery_source in ("tls_probe", "dns_doh", "nvd_api", "statuspage_api", "companies_house", "uk_ico_register"):
            continue
        if doc.category not in ("Privacy & DPA", "Trust & Security", "Subprocessors", "AI Governance", "Certifications & ISO"):
            continue
        url = doc.final_url or doc.requested_url
        if url in seen_urls:
            continue
        parsed = parse_policy_date_from_text(doc.extracted_text, now=now)
        if parsed:
            seen_urls.add(url)
            results.append(
                {
                    "title": doc.title or url,
                    "url": url,
                    "category": doc.category,
                    **parsed,
                }
            )
    results.sort(key=lambda r: (not r["stale"], -r["age_months"]))
    return results
