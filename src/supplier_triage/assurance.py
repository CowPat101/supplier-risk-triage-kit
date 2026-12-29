"""Offline assurance inventory from collector results. No probing of linked files or gates."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta
import re
from urllib.parse import urlsplit

from .collector import ssrf_block_reason
from .models import FetchedDocument

IASME = "https://iasme.co.uk/cyber-essentials/ncsc-certificate-search/"
CSA = "https://cloudsecurityalliance.org/star/registry"

# The single combined expression scans each line once, including short catalogue titles.
_TYPES = {
    **{f"iso{n}": (f"ISO {n}", rf"iso(?:[ /-]iec)?[ -]*{n}") for n in (27001, 27701, 22301, 9001)},
    "soc2": ("SOC 2", r"soc[ -]*2"),
    "soc3": ("SOC 3", r"soc[ -]*3"),
    "cyber_essentials": ("Cyber Essentials", r"cyber essentials(?: plus)?|ce plus"),
    "csa_star": ("CSA STAR", r"(?:csa|cloud security alliance) star|star registry"),
    "pci_dss": ("PCI DSS", r"pci[ -]dss|pci (?:aoc|attestation of compliance)"),
    "pen_test": ("Penetration testing", r"pen(?:etration)?[ -]?test(?:s|ed|ing)?|crest (?:attestation|letter)"),
    "cyber_insurance": ("Cyber insurance", r"cyber[ -](?:liability(?: insurance)?|insurance|risk insurance|cover)"),
    "dlp_controls": ("Data loss prevention", r"dlp|data[ -](?:loss|leakage)[ -]prevention"),
    "incident_response": ("Incident response", r"incident[ -]response|ir (?:plan|policy)"),
    "bcp_dr": ("Business continuity and disaster recovery", r"business continuity|disaster recovery|bcp(?:/dr)?|dr plan"),
    "vuln_disclosure": ("Vulnerability disclosure", r"(?:vulnerability|responsible|coordinated) disclosure|bug bounty|report a vulnerability|security\.txt"),
    "acceptable_use": ("Acceptable use policy", r"acceptable use (?:policy|terms)|aup"),
    "encryption_kms": ("Encryption and key management", r"encryption|encrypted (?:in transit|at rest)|key management|kms"),
    "access_control": ("Access control", r"access controls?|least privilege|rbac|role[ -]based access"),
    "secure_sdlc": ("Secure development", r"secure (?:software )?development|s?sdlc|secure coding"),
    "privacy_dpa": ("Privacy and DPA", r"privacy (?:notice|policy|statement)|data (?:processing|protection) (?:agreement|addendum)|dpa"),
    "modern_slavery_esg": ("Modern slavery and ESG", r"modern slavery|esg|environmental,? social and governance"),
}
_KIND = re.compile(r"\b(?:" + "|".join(f"(?P<{k}>{p})" for k, (_, p) in _TYPES.items()) + r")\b", re.I)
_PLATFORMS = {
    "SafeBase": "safebase.io", "Vanta Trust": "vanta.com", "Drata": "drata.com",
    "Whistic": "whistic.com", "Conveyor": "conveyor.com", "OneTrust": "onetrust.com",
    "Secureframe": "secureframe.com", "Wolfia": "wolfia.com",
}
_GATE = re.compile(
    r"🔒|\b(?:request (?:access|download|a copy)|get access|access required|upon request|on request|"
    r"under (?:an? )?nda|nda required|requires? (?:an? )?nda|sign (?:an? )?nda|"
    r"log[ -]?in (?:to|required)|sign[ -]?in (?:to|required)|gated|locked|private document|"
    r"customers only|available to customers)\b", re.I,
)
_RESTRICTED = re.compile(r"/(?:login|sign-in|request-access|settings|nda)(?:[/?#]|$)", re.I)
_UNCERTAIN = re.compile(
    r"\?|\b(?:planned|planning|pursuing|in progress|working towards?|coming soon|not yet|roadmap|"
    r"will implement|aim to|no longer|without|not|never|no (?:blocking|testing|exercises)|"
    r"(?:do|does|have|has)(?:n['’]t| not)|no (?:current |formal )?(?:soc|iso|cyber|dlp|incident|pen)|"
    r"(?:hosting|cloud|infrastructure) providers?|hosted (?:by|on)|aws|azure|google cloud|"
    r"(?:vendors?|suppliers?|customers?|you) (?:must|shall|should|may)|your (?:dlp|cyber insurance)|"
    r"dlp integration|integrate with)\b", re.I,
)
_DETAIL = re.compile(
    r"^(?:evidence of insurance|scope|certifi|holds certificate|issued|issuer|policy (?:no|number)|insur|underwrit|limit |cover|"
    r"period of insurance|from:|to:|valid |expir|effective date|latest issue|test(?:er| date)|"
    r"(?:conducted|performed|audited) by|auditor|date |for and on behalf of|"
    r"independent|crest|attestation|tabletop|breach notification|the plan|we (?:test|notify)|notification|exercises?)", re.I,
)


def _public(url: str) -> bool:
    # Link labels are untrusted. Do not turn inventory construction into a DNS lookup.
    return not ssrf_block_reason(url, resolve=False) and "@" not in urlsplit(url).netloc


def _portal(url: str, tag: str = "", title: str = "", text: str = "") -> str | None:
    host = urlsplit(url).hostname or ""
    centre = host.startswith("trust.") or re.search(r"trust[ -]?cent(?:re|er)", title, re.I)
    for name, domain in _PLATFORMS.items():
        brand = name.split()[0]
        if (host == domain or host.endswith("." + domain)
                or tag.lower() in {brand.lower(), name.lower()} or tag.lower().startswith(brand.lower() + " trust")
                or re.search(rf"\b(?:powered by|trust cent(?:re|er) by) {brand}\b", text, re.I)):
            return name
    if centre or re.search(r"/trust(?:-cent(?:re|er))?/?$", urlsplit(url).path, re.I):
        return ""
    return None


_DATE = r"(\d{4}-\d\d-\d\d|\d{1,2}[/-]\d{1,2}[/-]\d{4}|\d{1,2} [a-z]+ \d{4}|[a-z]+ \d{1,2},? \d{4})"
_ISSUE = r"issued?(?: on| date)?|date of issue|valid from|effective date|latest issue|test date|tested on|completed on|report date"
_EXPIRY = r"expir(?:es|y|ation|ed)(?: on| date)?|valid (?:until|through|to)|date of expiry"


def _date(text: str, label: str) -> date | None:
    match = re.search(rf"\b(?:{label})\s*[:_-]?\s*{_DATE}\b", text, re.I)
    if match:
        raw = match[1].replace(",", "").replace("/", "-")
        for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d %B %Y", "%d %b %Y", "%B %d %Y", "%b %d %Y"):
            try:
                return datetime.strptime(raw, fmt).date()
            except ValueError:
                continue
    return None


def freshness(issued: date | None, expires: date | None, *, today: date | None = None,
              annual: bool = False) -> str:
    """Inclusive expiry, 30 days' warning. Annual test age is not a certificate expiry."""
    today = today or date.today()
    if issued and (issued > today or (expires and issued > expires)):
        return "unknown"
    if annual and issued:
        review = issued + timedelta(days=365)
        expires = min(review, expires) if expires else review
    if not expires:
        return "unknown" if issued else "undated"
    left = (expires - today).days
    return "expired" if left < 0 else "expiring_soon" if left <= 30 else "current"


def _field(text: str, pattern: str) -> str:
    match = re.search(pattern, text, re.I)
    return match[1].strip(" .:-") if match else ""


def _facts(kind: str, text: str) -> dict:
    insurance = kind == "cyber_insurance"
    issued = _date(text, _ISSUE + (r"|from" if insurance else ""))
    expires = _date(text, _EXPIRY + (r"|to" if insurance else ""))
    age = freshness(issued, expires, annual=kind == "pen_test")
    if not expires and age != "expired" and re.search(rf"\b(?:{_EXPIRY})\b", text, re.I):
        age = "unknown"
    issuer = _field(text, r"\b(?:issued by|issuer|certification body|insurer|insured by|underwritten by|"
                          r"for and on behalf of|auditor|tester|(?:performed|conducted|audited) by)"
                          r"[: \n]+([^\n,;:|.]{2,95}?)(?= +(?:scope|expir|valid |certifi|cover|limit |issued)|[\n,;:|.]|$)")
    identifier = _field(text, r"\b(?:cert(?:ificate|ification)?|policy|report) (?:no\.?|number|id|#)"
                              r"[:# \n]*((?:IS |FS |BCMS )?[\w/-]*\d[\w./-]*)")
    return dict(issuer=issuer, identifier=identifier, issued=str(issued or ""),
                expires=str(expires or ""), freshness=age)


@dataclass
class Evidence:
    kind: str
    text: str
    title: str
    doc: FetchedDocument
    gate: str = ""
    denied: bool = False

    def item(self, portal: bool) -> dict:
        pdf = self.doc.is_pdf
        listed = portal and len(self.title) <= 95 and self.text == self.title and self.title != self.doc.title and not self.title.endswith(".")
        policy = self.kind in {"privacy_dpa", "acceptable_use", "vuln_disclosure", "modern_slavery_esg"}
        dedicated = policy and self.text == self.doc.title
        status = "Gated" if self.gate else "Found" if pdf or listed or dedicated else "Self-Claimed"
        source = "Public PDF" if pdf else "Trust Centre Listing" if portal else "Vendor Web Page"
        summary = " ".join(self.text.split())[:550]
        if self.gate:
            summary = f"Ask Vendor for access to {self.title}."
        if self.kind == "cyber_essentials":
            summary += f" Check the organisation and certificate manually at {IASME}"
        if self.kind == "csa_star":
            summary += f" Check the service and assessment level at {CSA}"
        return dict(type=self.kind, label=_TYPES[self.kind][0], title=self.title, status=status,
                    url=self.doc.final_url, gated=bool(self.gate), provenance=source, summary=summary,
                    confidence="low" if self.gate else "medium" if status == "Self-Claimed" else "high",
                    **_facts(self.kind, "" if self.gate else self.text))


def _lines(doc: FetchedDocument):
    for raw in [doc.title, *doc.extracted_text.splitlines()]:
        line = " ".join(raw.split())
        if line:
            yield re.sub(r"^(?:REPORTS|COMPLIANCE)(?=[A-Z])", "", line)


def evidence(doc: FetchedDocument):
    """Keep metadata local to a document entry. Never borrow fields from another control."""
    if not doc.usable_for_evidence or not doc.extracted_text.strip() or not _public(doc.final_url):
        return
    if urlsplit(doc.final_url).hostname == "cloudsecurityalliance.org":
        return
    links = {label: url for url, label, _ in doc.discovered_links if label and _public(url)}
    lines = list(_lines(doc))
    download = links.get("Download", "")
    # A repeated 'Download' label is only unambiguous when all targets agree.
    if len({url for url, label, _ in doc.discovered_links if label == "Download"}) > 1:
        download = ""
    for i, line in enumerate(lines):
        if download and _RESTRICTED.search(download):
            line = line.removesuffix("Download")
        matches = list(_KIND.finditer(line))
        if not matches:
            continue
        if _UNCERTAIN.search(line):
            for match in matches:
                if re.search(r"\bwe (?:have no|(?:do not|don['’]t) (?:have|maintain|carry|use|perform|conduct)) "
                             r"(?:(?:a|an|any|formal|documented) )*$", line[:match.start()], re.I):
                    yield Evidence(match.lastgroup, line, match[0], doc, denied=True)
            continue
        following = lines[i+1:i+10]
        next_line = following[0] if following else ""
        linked = links.get(line, "")
        gate = ""
        if linked and _RESTRICTED.search(linked):
            gate = linked
        elif lines[i] != line and download:
            gate = download
        elif _GATE.search(line) or re.match(r"^request (?:soc|iso|pen)", line, re.I):
            gate = linked or doc.final_url
        elif len(line) < 140 and _GATE.fullmatch(next_line.strip(" .↗")):
            gate = links.get(next_line, doc.final_url)
        kinds = list(dict.fromkeys(m.lastgroup for m in matches))
        if "iso27001" in kinds and re.search(r"\b27701\b", line):
            if "iso27701" not in kinds:
                kinds.append("iso27701")
        for kind in kinds:
            matched = next((m for m in matches if m.lastgroup == kind), None)
            context = [line]
            if len(kinds) == 1 and not gate:
                for extra in following:
                    continuation = context[-1].endswith(":") and doc.is_pdf
                    if _KIND.search(extra) or not (continuation or _DETAIL.match(extra)) or _UNCERTAIN.search(extra):
                        break
                    context.append(extra)
                if doc.is_pdf:
                    for prev in reversed(lines[max(i-6, 0):i]):
                        if _KIND.search(prev) or not _DETAIL.match(prev) or _UNCERTAIN.search(prev):
                            break
                        context.insert(0, prev)
            title = _GATE.sub("", line).strip(" ↗|:–-()") if gate else line
            if gate:
                title = re.sub("^Request ", "", title, flags=re.I)
            if gate and (len(title) > 100 or len(kinds) > 1):
                # Extract a visible document name, never the whole paragraph or a page title.
                name = re.search(rf"\b(?:{_TYPES[kind][1]})(?:.{0,40}?)\b(?:polic(?:y|ies)|reports?|certificates?|plans?|letters?)\b",
                                 line, re.I)
                if not name:
                    continue
                title = name[0]
            elif len(title) > 145:
                title = matched[0] if matched else line[:145]
            yield Evidence(kind, "\n".join(context), title, doc, gate)


def _registry(doc, vendor_name):
    """Verify only the existence of a named CSA entry, never its underlying controls."""
    url = urlsplit(doc.final_url)
    if url.hostname != "cloudsecurityalliance.org":
        return None
    if (vendor_name and url.scheme == "https" and re.fullmatch(r"/star/registry/[^/]+(?:/services/[^/]+)?/?", url.path)
            and re.fullmatch(r"STAR Registry (?:Listing|Entries) for " + re.escape(vendor_name.strip())
                             + r"(?: \| CSA)?", doc.title, re.I)
            and re.search(r"\bSTAR Level [12]\b", doc.extracted_text, re.I)):
        return dict(type="csa_star", label="CSA STAR", title=doc.title, url=doc.final_url,
                    provenance="Registry Verified", status="Verified", gated=False, confidence="high",
                    summary="CSA registry listing confirmed. Check the individual assessments and their dates.",
                    **_facts("csa_star", ""))
    return None


def extract_assurance_profile(documents, *, vendor_name="", vendor_url="", timeout=4.0) -> tuple[list[dict], dict]:
    """Use fetched material only. vendor_url and timeout are reserved for optional lookups."""
    trust = dict(platform="", url="", gated_documents=[])
    best, gates = {}, {}
    rank = {"Verified": 3, "Found": 2, "Self-Claimed": 1}

    def quality(row):
        return (rank[row["status"]], row["provenance"] == "Public PDF",
                bool(row["issued"] or row["expires"]), row["provenance"] == "Vendor Web Page",
                len(row["summary"]))

    for doc in documents:
        if not doc.usable_for_evidence or not doc.extracted_text.strip() or not _public(doc.final_url):
            continue
        if urlsplit(doc.final_url).hostname == "cloudsecurityalliance.org":
            if entry := _registry(doc, vendor_name):
                best["csa_star", ""] = entry
            continue
        platform = _portal(doc.final_url, doc.platform_tag, doc.title, doc.extracted_text)
        if platform is not None and (platform or not trust["url"]):
            trust.update(platform=platform, url=doc.final_url)
        if not trust["url"] or trust["url"].startswith("http://"):
            for url, label, _ in sorted(doc.discovered_links, key=lambda link: not link[0].startswith("https://")):
                if _public(url) and (_portal(url) is not None or re.search(r"trust cent(?:re|er)", label, re.I)):
                    trust.update(platform=_portal(url) or "", url=url)
                    break
        for hit in evidence(doc):
            if hit.denied:
                continue
            item = hit.item(platform is not None)
            if hit.gate:
                key = hit.kind, hit.title.casefold(), hit.gate
                if key not in gates:
                    gates[key] = item
                    trust["gated_documents"].append(dict(
                        title=hit.title, type=hit.kind, url=hit.gate,
                        ask_question=f"Could you please grant access to “{hit.title}” at {hit.gate} and confirm its scope and dates?",
                    ))
                continue
            variant = item["identifier"]
            if re.search(r"bridge letter", hit.text, re.I):
                variant = "bridge"
            elif doc.is_pdf:
                variant = doc.final_url
            key = hit.kind, variant
            if key not in best or quality(item) > quality(best[key]):
                best[key] = item
    rows = [*best.values(), *gates.values()]
    present = {r["type"] for r in rows}
    for kind, (label, _) in _TYPES.items():
        if kind not in present:
            rows.append(dict(type=kind, label=label, title="", status="Missing", url="", gated=False,
                             provenance="Missing", summary=f"Ask Vendor for {label} evidence.",
                             confidence="low", issuer="", identifier="", issued="", expires="", freshness="unknown"))
    return rows, trust
