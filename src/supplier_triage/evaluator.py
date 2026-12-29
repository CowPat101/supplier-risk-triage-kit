"""High-precision, evidence-backed evaluator for the 18 TPRM & AI/Agentic checks."""

from __future__ import annotations

from dataclasses import dataclass, replace
import re
from typing import Any

from . import attribution
from .collector import is_garbled_text_line
from .discovery import (
    extract_bug_bounty_links,
    extract_named_subprocessors,
    extract_policy_freshness,
)
from .models import CheckFinding, FetchedDocument


ROADMAP_GUARD_RE = re.compile(
    r"\b(?:coming\s+soon|on\s+(?:our|the)\s+roadmap|planned\s+for|in\s+progress|"
    r"working\s+towards?|pursuing\s+(?:soc\s*2|iso)|targeting\s+q[1-4]|"
    r"expected\s+in\s+20\d{2}|future\s+release|under\s+development|"
    r"not\s+yet\s+(?:available|supported|certified|completed|audited|implemented)|"
    r"planned|audit\s+(?:is\s+)?(?:underway|ongoing)|certification\s+(?:is\s+)?(?:underway|ongoing))\b",
    re.IGNORECASE,
)

# Typographic apostrophes (U+2019, U+2018, U+02BC, U+2032) are normalised to ASCII before matching,
# so "don\u2019t hold" is recognised the same as "don't hold".
_APOSTROPHES_RE = re.compile("[\u2019\u2018\u02bc\u2032`\u00b4]")


def normalise_apostrophes(text: str) -> str:
    """Replace typographic apostrophes with ASCII apostrophes (1:1, so match offsets are preserved)."""
    return _APOSTROPHES_RE.sub("'", text)


_NEG_VERBS = r"(?:have|hold|maintain|possess|offer|support|provide|sign|undergo|publish|completed?|obtained?)"

NEGATION_GUARD_RE = re.compile(
    r"\b(?:do\s+not\s+(?:currently\s+|yet\s+)?" + _NEG_VERBS + r"|"
    r"does\s+not\s+(?:currently\s+|yet\s+)?" + _NEG_VERBS + r"|"
    r"(?:don|doesn)'?t\s+(?:currently\s+|yet\s+)?" + _NEG_VERBS + r"|"
    r"(?:haven|hasn)'?t\s+(?:yet\s+)?(?:been\s+)?(?:completed|obtained|achieved|undergone|certified)|"
    r"not\s+(?:yet\s+)?been\s+(?:certified|audited|accredited)|"
    r"not\s+(?:currently\s+)?(?:certified|compliant|supported|available|offered|audited|accredited|"
    r"soc\s*2(?:\s+type\s+(?:i{1,2}|[12]))?|iso\s*27001|hipaa|cyber\s+essentials)|"
    r"no\s+(?:soc\s*2|iso\s*27001|sso|saml|mfa|2fa|baa|dpa|bug\s+bounty|audit\s+logs?|sub[\s-]?processor\s+list)|"
    r"no\s+(?:current\s+|formal\s+|independent\s+|external\s+)?(?:soc\s*2|iso(?:/iec)?\s*\d{4,5})"
    r"(?:\s*(?:,|or|and|/)\s*(?:soc\s*2|iso(?:/iec)?\s*\d{4,5}))*\s+(?:certifications?|accreditations?|attestations?|audits?|reports?)|"
    r"without\s+(?:sso|saml|mfa|encryption|audit\s+logs?)|"
    r"cannot\s+(?:sign|offer|provide|support|guarantee)\s+(?:a\s+)?(?:dpa|baa|sso|sla))\b",
    re.IGNORECASE,
)

POLARITY_RANK = {"affirmed": 2, "roadmap": 1, "negated": 0}


def classify_claim_polarity(sentence: str, match_start: int, match_end: int) -> str:
    """Classify whether a matched control claim is affirmed, roadmap/planned, or negated."""
    # Extract local clause window around the match to avoid cross-clause false triggers
    win_start = max(0, match_start - 95)
    win_end = min(len(sentence), match_end + 55)
    window = normalise_apostrophes(sentence[win_start:win_end])

    # Split on strong clause boundaries and keep the segment containing the match
    rel_pos = match_start - win_start
    best_seg = window
    offset = 0
    for seg in re.split(r"(?:;|\s+—\s+|\s+--\s+)", window):
        seg_end = offset + len(seg)
        if offset <= rel_pos <= seg_end + 3:
            best_seg = seg
            break
        offset = seg_end + 1

    if ROADMAP_GUARD_RE.search(best_seg):
        return "roadmap"
    if NEGATION_GUARD_RE.search(best_seg):
        return "negated"
    return "affirmed"


@dataclass
class EvidenceHit:
    url: str
    snippet: str
    tag: str
    category: str
    relevance: int = 0
    polarity: str = "affirmed"  # affirmed | roadmap | negated


def split_sentences(text: str) -> list[str]:
    """Split extracted page text into clean, non-garbled sentences/clauses."""
    chunks: list[str] = []
    for line in text.splitlines():
        line = " ".join(line.split()).strip()
        if not line or is_garbled_text_line(line):
            continue
        parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])", line)
        for p in parts:
            p = p.strip()
            if len(p) >= 15 and not is_garbled_text_line(p):
                chunks.append(p)
    return chunks


def clip_snippet(text: str, max_len: int = 230) -> str:
    clean = " ".join(text.split()).strip()
    if len(clean) <= max_len:
        return clean
    clipped = clean[: max_len - 1].rsplit(" ", 1)[0]
    return clipped.rstrip(",;:-") + "…"


def _usable_docs(documents: list[FetchedDocument]) -> list[FetchedDocument]:
    """Strictly restrict evidence evaluation to HTTP 200 documents with real extracted text."""
    return [d for d in documents if d.usable_for_evidence]


def _score_doc_relevance(
    doc: FetchedDocument,
    preferred_url_pattern: str | None = None,
    demoted_url_pattern: str | None = None,
    preferred_categories: tuple[str, ...] = (),
) -> int:
    score = 0
    url_and_title = f"{doc.final_url} {doc.title}"
    if preferred_categories and doc.category in preferred_categories:
        score += 12
    if preferred_url_pattern and re.search(preferred_url_pattern, url_and_title, re.IGNORECASE):
        score += 20
    if demoted_url_pattern and re.search(demoted_url_pattern, url_and_title, re.IGNORECASE):
        score -= 30
    if doc.is_pdf and doc.extracted_text:
        score += 4
    return score


def _own_claim_candidates(doc: FetchedDocument, regex: re.Pattern, neg_regex: re.Pattern | None) -> list[tuple[str, str]]:
    """Certification mentions that are about the supplier itself."""
    context = attribution.page_context(doc.final_url)
    names = attribution.names_from_url(doc.final_url)
    sents = attribution.sentences(doc.extracted_text)
    found: list[tuple[str, str]] = []
    for i, sent in enumerate(sents):
        if len(sent) < 15 or is_garbled_text_line(sent):
            continue
        matches = [m for m in regex.finditer(sent) if not attribution.foreign_claim(sent, m.start(), m.end())]
        if not matches or (neg_regex and neg_regex.search(sent)):
            continue
        if context == "register":
            continue
        m = matches[0]
        following = sents[i + 1] if i + 1 < len(sents) else ""
        if attribution.is_question(sent):
            pol = attribution.answer_polarity(sent, following) if context != "editorial" else ""
            if not pol:
                continue
            found.append((f"{sent} {following}", pol))
        else:
            if context == "editorial" and not attribution.own_voice(sent, m.start(), names):
                continue
            found.append((sent, classify_claim_polarity(sent, m.start(), m.end())))
        if found[-1][1] == "affirmed":
            break
    return found


def _without_foreign_claims(docs: list[FetchedDocument]) -> list[FetchedDocument]:
    """Drop mentions of other companies' certificates so they cannot verify the supplier's."""
    any_cert = re.compile(r"\b(?:iso(?:/iec)?\s*\d{4,5}|soc\s*[123]|cyber\s+essentials)\b", re.IGNORECASE)
    cleaned = []
    for doc in docs:
        if not doc.extracted_text or not any_cert.search(doc.extracted_text):
            cleaned.append(doc)
            continue
        sents = attribution.sentences(doc.extracted_text)
        kept = [s for s in sents if not ((m := any_cert.search(s)) and attribution.foreign_claim(s, m.start(), m.end()))]
        cleaned.append(doc if len(kept) == len(sents) else replace(doc, extracted_text="\n".join(kept)))
    return cleaned


def _find_hits(
    docs: list[FetchedDocument],
    pattern: str,
    tag: str,
    negative_pattern: str | None = None,
    url_filter: str | None = None,
    preferred_url_pattern: str | None = None,
    demoted_url_pattern: str | None = None,
    preferred_categories: tuple[str, ...] = (),
    exclude_url_pattern: str | None = None,
    flags: int = re.IGNORECASE,
    own_claims: bool = False,
) -> list[EvidenceHit]:
    regex = re.compile(pattern, flags)
    neg_regex = re.compile(negative_pattern, flags) if negative_pattern else None
    url_regex = re.compile(url_filter, re.IGNORECASE) if url_filter else None
    excl_regex = re.compile(exclude_url_pattern, re.IGNORECASE) if exclude_url_pattern else None
    hits: list[EvidenceHit] = []
    seen_urls: set[str] = set()

    for doc in docs:
        if doc.final_url in seen_urls:
            continue
        if url_regex and not url_regex.search(doc.final_url):
            continue
        if excl_regex and excl_regex.search(doc.final_url):
            continue
        if not doc.extracted_text:
            continue
        rel = _score_doc_relevance(
            doc,
            preferred_url_pattern=preferred_url_pattern,
            demoted_url_pattern=demoted_url_pattern,
            preferred_categories=preferred_categories,
        )
        best_hit: EvidenceHit | None = None
        if own_claims:
            candidates = _own_claim_candidates(doc, regex, neg_regex)
        else:
            candidates = []
            for sent in split_sentences(doc.extracted_text):
                m = regex.search(sent)
                if m:
                    if neg_regex and neg_regex.search(sent):
                        continue
                    candidates.append((sent, classify_claim_polarity(sent, m.start(), m.end())))
                    if candidates[-1][1] == "affirmed":
                        break
        for sent, pol in candidates:
            cand = EvidenceHit(
                url=doc.final_url,
                snippet=clip_snippet(sent),
                tag=tag,
                category=doc.category,
                relevance=rel,
                polarity=pol,
            )
            if pol == "affirmed":
                best_hit = cand
                break
            if best_hit is None or POLARITY_RANK[pol] > POLARITY_RANK[best_hit.polarity]:
                best_hit = cand
        if best_hit is not None:
            hits.append(best_hit)
            seen_urls.add(doc.final_url)

    hits.sort(key=lambda h: (POLARITY_RANK.get(h.polarity, 2), h.relevance), reverse=True)
    return hits


def _unique_urls(hits: list[EvidenceHit], limit: int = 3) -> list[str]:
    ordered = sorted(hits, key=lambda h: h.relevance, reverse=True)
    urls: list[str] = []
    for h in ordered:
        if h.url not in urls:
            urls.append(h.url)
        if len(urls) >= limit:
            break
    return urls


def _ask_vendor(check_cfg: dict[str, Any], reason: str) -> CheckFinding:
    return CheckFinding(
        check_id=check_cfg["id"],
        number=int(check_cfg["number"]),
        group=check_cfg["group"],
        name=check_cfg["name"],
        ai_only=bool(check_cfg.get("ai_only", False)),
        status="ASK_VENDOR",
        summary=reason,
        evidence_snippet="",
        source_urls=[],
        provenance="Ask Vendor",
    )


def _na_finding(check_cfg: dict[str, Any]) -> CheckFinding:
    return CheckFinding(
        check_id=check_cfg["id"],
        number=int(check_cfg["number"]),
        group=check_cfg["group"],
        name=check_cfg["name"],
        ai_only=bool(check_cfg.get("ai_only", False)),
        status="N/A",
        summary="Not applicable — supplier evaluated as non-AI (--no-ai).",
        evidence_snippet="",
        source_urls=[],
        provenance="N/A",
    )


def _make_finding(
    check_cfg: dict[str, Any],
    status: str,
    summary: str,
    hits: list[EvidenceHit],
    detected_items: list[str] | None = None,
    extra_urls: list[str] | None = None,
) -> CheckFinding:
    ordered_hits = sorted(
        hits,
        key=lambda h: (POLARITY_RANK.get(h.polarity, 2), h.relevance),
        reverse=True,
    )
    urls = _unique_urls(ordered_hits, limit=3)
    for eu in extra_urls or []:
        if eu not in urls and len(urls) < 4:
            urls.append(eu)
    snippet = ordered_hits[0].snippet if ordered_hits else ""
    if status in ("GREEN", "AMBER", "RED") and (not urls or not snippet):
        return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])

    # Negation & roadmap-claim guard: prevent GREEN (or false AMBER) on negated/planned controls.
    # C12 (model training opt-out) & C13 (ZDR) use positive negation ("do not train") so skip negation guard there,
    # while still applying the roadmap guard across all checks.
    cid = check_cfg["id"]
    if ordered_hits and status in ("GREEN", "AMBER"):
        has_affirmed = any(h.polarity == "affirmed" for h in ordered_hits)
        has_roadmap = any(h.polarity == "roadmap" for h in ordered_hits)
        all_negated = all(h.polarity == "negated" for h in ordered_hits)
        if not has_affirmed:
            if all_negated and cid not in ("C12", "C13"):
                status = "RED"
                summary = (
                    "[Negation guard] Matched public text indicates this control is not currently in place. "
                    + summary
                )
            elif has_roadmap and status == "GREEN":
                status = "AMBER"
                summary = (
                    "[Roadmap guard] Matched public text indicates a planned/in-progress capability rather than a verified current control. "
                    + summary
                )

    return CheckFinding(
        check_id=cid,
        number=int(check_cfg["number"]),
        group=check_cfg["group"],
        name=check_cfg["name"],
        ai_only=bool(check_cfg.get("ai_only", False)),
        status=status,
        summary=summary,
        evidence_snippet=snippet,
        source_urls=urls,
        detected_items=detected_items or [],
    )


# --- Data-sensitivity auto-tiering signal detector ---


def detect_data_sensitivity_signals(documents: list[FetchedDocument]) -> tuple[list[str], list[str]]:
    """Detect verifiable sensitive-data / Article 28 processor signals in public privacy/DPA pages.

    Returns (reasons, source_urls) for auto-escalating Tier 3 -> Tier 2 when callers omit --sensitive-data.
    """
    usable = _usable_docs(documents)
    privacy_docs = [
        d
        for d in usable
        if d.category == "Privacy & DPA"
        or re.search(r"privacy|dpa|data[\s-]protection|data[\s-]processing|gdpr", f"{d.final_url} {d.title}", re.IGNORECASE)
    ]
    if not privacy_docs:
        return [], []

    neg_guard = (
        r"(?:do\s+not|does\s+not|never|don't|will\s+not)\s+(?:collect|process|store|handle|receive)\s+"
        r"(?:any\s+)?(?:special\s+categor|sensitive\s+personal|personal\s+data|health\s+data|patient)"
    )

    signal_specs = (
        (
            "Special category personal data processing declared in public Privacy Notice",
            r"\b(?:special\s+categor(?:y|ies)\s+(?:of\s+)?(?:personal\s+)?data|article\s+9\s+(?:of\s+the\s+)?(?:uk\s+)?gdpr|"
            r"health\s+(?:and\s+medical\s+)?data.{0,60}(?:collect|process|record|store)|"
            r"(?:collect|process|store).{0,60}(?:special\s+categor|health\s+data|biometric\s+data|criminal\s+offence\s+data))\b",
        ),
        (
            "GDPR / UK GDPR Article 28 Data Processor role declared in public Privacy Notice/DPA",
            r"\b(?:article\s+28\b.{0,80}(?:processor|uk\s+gdpr|gdpr|data\s+protection)|"
            r"(?:act|acts|acting)\s+as\s+(?:a\s+)?(?:data\s+)?processor\s+(?:under|for|on\s+behalf\s+of)|"
            r"we\s+are\s+a\s+data\s+processor\s+for)\b",
        ),
        (
            "Resident, tenant, patient, vulnerable customer, or employee personal data processing declared",
            r"\b(?:residents?'?\s+personal\s+data|tenants?'?\s+personal\s+data|patients?'?\s+personal\s+data|"
            r"vulnerable\s+(?:customer|resident|tenant|occupier)s?.{0,80}(?:data|information)|"
            r"(?:collect|process|hold|store).{0,80}(?:personal\s+data\s+(?:of|about|relating\s+to)\s+(?:residents?|tenants?|patients?|homeowners?|employees?)|"
            r"residents?,?\s+(?:tenants?|customers?)\s+and\s+(?:employees?|staff)))\b",
        ),
    )

    reasons: list[str] = []
    source_urls: list[str] = []
    for reason_label, pattern in signal_specs:
        hits = _find_hits(
            privacy_docs,
            pattern,
            reason_label,
            negative_pattern=neg_guard,
            preferred_url_pattern=r"privacy[\s-]notice|privacy[\s-]policy|privacy|dpa|data[\s-]protection",
            demoted_url_pattern=r"cookie|accessibility|iso[\s-]?9001|iso[\s-]?14001",
            preferred_categories=("Privacy & DPA",),
        )
        if hits:
            reasons.append(reason_label)
            if hits[0].url not in source_urls:
                source_urls.append(hits[0].url)

    return reasons, source_urls


# --- Individual high-precision check evaluators ---


def _has_verified_cert_evidence(docs: list[FetchedDocument], matched_urls: set[str]) -> tuple[bool, list[str]]:
    """Distinguish formal/verifiable certificate evidence from bare self-claimed marketing copy."""
    verification_signals: list[str] = []
    cert_pdfs: list[str] = []

    registrar_re = re.compile(
        r"\b(?:bsi\b|ukas\b|lrqa\b|dnv\b|sgs\b|bureau\s+veritas|nqa\b|alcumus|isoqar|iasme\b|"
        r"intertek|t[uü]v\s+(?:rheinland|s[uü]d|nord)|coalfire|schellman|a[\s-]?lign|"
        r"deloitte|pwc\b|ernst\s*&\s*young|kpmg\b|bdo\b|johanson\s+group|prescient\s+assurance|"
        r"aicpa\s+(?:auditor|soc\s*2)|independent\s+(?:third[\s-]party\s+)?auditor)\b",
        re.IGNORECASE,
    )
    cert_num_re = re.compile(
        r"\b(?:certificate\s+(?:no\.?|number|#)\s*[:#]?\s*[A-Z0-9/-]{4,}|"
        r"cert(?:ification)?\s+(?:id|no\.?|number)\s*[:#]?\s*[A-Z0-9/-]{4,}|"
        r"(?:is|fs|ems|ohs|bcms)\s+\d{5,7}\b|iasme[\s-]ce[\s-][a-z0-9-]{4,})\b",
        re.IGNORECASE,
    )
    expiry_re = re.compile(
        r"(?:certificate|certification|iso\s*27001|soc\s*2|cyber\s+essentials).{0,90}"
        r"(?:valid\s+(?:until|through|to)|expir(?:es|y|ing)\s*(?:on|date)?\s*[:#]?\s*\d|"
        r"certification\s+period|issued\s+on\s+\d)",
        re.IGNORECASE,
    )

    for doc in docs:
        if doc.is_pdf and doc.usable_for_evidence:
            low_u = f"{doc.final_url} {doc.title}".lower()
            if any(k in low_u for k in ("iso", "27001", "27701", "22301", "42001", "soc", "cyber", "cert", "attestation", "dpf")):
                cert_pdfs.append(doc.final_url)
                verification_signals.append("Certificate/Attestation PDF")

        # Only inspect documents that matched C01 or are trust-centre / certification pages
        if doc.final_url not in matched_urls and doc.category != "Certifications & ISO":
            continue
        if doc.platform_tag and "Trust Centre" in doc.platform_tag and doc.usable_for_evidence:
            verification_signals.append(doc.platform_tag)
        if re.search(r"^https?://trust\.", doc.final_url, re.IGNORECASE) and doc.usable_for_evidence and doc.char_count >= 1500:
            verification_signals.append("Public Trust Centre")

        text = doc.extracted_text or ""
        if registrar_re.search(text):
            verification_signals.append("Named Registrar / Auditor")
        if cert_num_re.search(text):
            verification_signals.append("Certificate Number")
        if expiry_re.search(text):
            verification_signals.append("Validity / Expiry Date")

    dedup_signals = list(dict.fromkeys(verification_signals))
    return bool(dedup_signals), cert_pdfs


def eval_c01_iso_attestations(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    # Do not credit a supplier with its cloud host's certifications (e.g. "hosted on AWS, which maintains SOC 2 Type II")
    cloud_host_neg = (
        r"(?:hosted\s+on|runs?\s+on|built\s+on|infrastructure\s+provided\s+by).{0,55}"
        r"\b(?:amazon\s+web\s+services|aws|google\s+cloud|gcp|microsoft\s+azure|azure|heroku|digitalocean|hetzner)\b"
        r".{0,40}\b(?:which|that)\s+(?:maintains?|holds?|is|are|has)\b"
    )
    pref_url = r"iso[\s-]?27001|iso[\s-]?27701|iso[\s-]?22301|iso[\s-]?42001|cyber[\s-]?essentials|soc[\s-]?2|accreditation|certification|security|trust|esg|sustainability|impact|annual[\s-]report|compliance"
    demote_url = r"\bico\b|ico\.org\.uk|information[\s-]commissioner|cookie|accessibility|gender|privacy[\s-]notice"
    pref_cats = ("Certifications & ISO", "Trust & Security")
    # Never cite an ICO registration page as primary evidence for ISO / SOC 2 certifications
    excl_ico = r"(?:/ico(?:/|$)|ico\.org\.uk|information-commissioner)"

    iso27001 = _find_hits(docs, r"\biso(?:/iec)?\s*27001\b", "ISO 27001", own_claims=True, negative_pattern=cloud_host_neg, preferred_url_pattern=pref_url, demoted_url_pattern=demote_url, preferred_categories=pref_cats, exclude_url_pattern=excl_ico)
    iso27701 = _find_hits(docs, r"\biso(?:/iec)?\s*27701\b", "ISO 27701", own_claims=True, negative_pattern=cloud_host_neg, preferred_url_pattern=pref_url, demoted_url_pattern=demote_url, preferred_categories=pref_cats, exclude_url_pattern=excl_ico)
    iso22301 = _find_hits(docs, r"\biso\s*22301\b", "ISO 22301", own_claims=True, negative_pattern=cloud_host_neg, preferred_url_pattern=pref_url, demoted_url_pattern=demote_url, preferred_categories=pref_cats, exclude_url_pattern=excl_ico)
    iso42001 = _find_hits(docs, r"\biso(?:/iec)?\s*42001\b", "ISO 42001", own_claims=True, negative_pattern=cloud_host_neg, preferred_url_pattern=pref_url, demoted_url_pattern=demote_url, preferred_categories=pref_cats, exclude_url_pattern=excl_ico)
    ce_plus = _find_hits(docs, r"\bcyber\s+essentials\s+plus\b", "Cyber Essentials Plus", own_claims=True, negative_pattern=cloud_host_neg, preferred_url_pattern=pref_url, demoted_url_pattern=demote_url, preferred_categories=pref_cats, exclude_url_pattern=excl_ico)
    ce_basic = _find_hits(docs, r"\bcyber\s+essentials\b", "Cyber Essentials", own_claims=True, negative_pattern=cloud_host_neg, preferred_url_pattern=pref_url, demoted_url_pattern=demote_url, preferred_categories=pref_cats, exclude_url_pattern=excl_ico)
    soc2_t2 = _find_hits(docs, r"\bsoc\s*2\s*type\s*(?:ii|2)\b", "SOC 2 Type II", own_claims=True, negative_pattern=cloud_host_neg, preferred_url_pattern=pref_url, demoted_url_pattern=demote_url, preferred_categories=pref_cats, exclude_url_pattern=excl_ico)
    soc2_t1 = _find_hits(docs, r"\bsoc\s*2\s*type\s*(?:i|1)\b", "SOC 2 Type I", own_claims=True, negative_pattern=cloud_host_neg, preferred_url_pattern=pref_url, demoted_url_pattern=demote_url, preferred_categories=pref_cats, exclude_url_pattern=excl_ico)
    soc2_gen = _find_hits(docs, r"\bsoc\s*2\b", "SOC 2", own_claims=True, negative_pattern=cloud_host_neg, preferred_url_pattern=pref_url, demoted_url_pattern=demote_url, preferred_categories=pref_cats, exclude_url_pattern=excl_ico)
    pentest = _find_hits(
        docs,
        r"\b(?:penetration\s+test(?:s|ing)?|pen[\s-]?test(?:s|ing)?|third[\s-]party\s+security\s+(?:audit|assessment))\b",
        "Penetration Testing",
        negative_pattern=attribution.TEST_PROHIBITION.pattern,
        preferred_url_pattern=pref_url,
        demoted_url_pattern=demote_url,
        preferred_categories=pref_cats,
        exclude_url_pattern=excl_ico,
    )

    detected: list[str] = []
    all_hits: list[EvidenceHit] = []
    for label, group_hits in (
        ("SOC 2 Type II", soc2_t2),
        ("ISO/IEC 27001", iso27001),
        ("ISO/IEC 27701", iso27701),
        ("ISO 22301", iso22301),
        ("ISO/IEC 42001", iso42001),
        ("Cyber Essentials Plus", ce_plus),
        ("SOC 2 Type I", soc2_t1),
        ("Penetration Testing", pentest),
    ):
        if group_hits:
            detected.append(label)
            all_hits.extend(group_hits)

    if not ce_plus and ce_basic:
        detected.append("Cyber Essentials")
        all_hits.extend(ce_basic)

    if not soc2_t2 and not soc2_t1 and soc2_gen:
        detected.append("SOC 2 (type unspecified)")
        all_hits.extend(soc2_gen)

    if not all_hits:
        return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])

    # Honest grading when every matched certification statement is negated or planned:
    # never describe a public denial ("We don't hold SOC 2 or ISO 27001 certification yet.") as "self-claimed".
    affirmed_hits = [h for h in all_hits if h.polarity == "affirmed"]
    if not affirmed_hits:
        negated_hits = [h for h in all_hits if h.polarity == "negated"]
        roadmap_hits = [h for h in all_hits if h.polarity == "roadmap"]
        denial_labels = list(dict.fromkeys(h.tag for h in negated_hits + roadmap_hits))
        if negated_hits:
            # Put the explicit denial first so the quoted evidence is the vendor's own statement.
            ordered = sorted(negated_hits, key=lambda h: h.relevance, reverse=True) + roadmap_hits
            if roadmap_hits:
                summary = (
                    "[Negation guard] Vendor publicly states it does not currently hold "
                    f"{', '.join(denial_labels)} certification; public text describes it as planned or in progress."
                )
            else:
                summary = (
                    "[Negation guard] Vendor publicly states it does not hold "
                    f"{', '.join(denial_labels)} certification or attestation."
                )
            finding = _make_finding(
                check_cfg, "RED", summary, ordered, detected_items=denial_labels + ["Publicly stated: not certified"]
            )
            finding.status = "RED"
            # _make_finding ranks roadmap above negated; quote the vendor's explicit denial instead.
            denial = max(negated_hits, key=lambda h: h.relevance)
            finding.evidence_snippet = denial.snippet
            finding.source_urls = [denial.url] + [u for u in finding.source_urls if u != denial.url]
            return finding
        ordered = sorted(roadmap_hits, key=lambda h: h.relevance, reverse=True)
        finding = _make_finding(
            check_cfg,
            "AMBER",
            "[Roadmap guard] Public text describes "
            f"{', '.join(denial_labels)} certification as planned or in progress, not currently held.",
            ordered,
            detected_items=denial_labels + ["Planned / in progress"],
        )
        return finding

    # Only affirmed statements count towards verified / self-claimed assurance.
    all_hits = affirmed_hits
    soc2_t2 = [h for h in soc2_t2 if h.polarity == "affirmed"]
    iso27001 = [h for h in iso27001 if h.polarity == "affirmed"]
    affirmed_tags = {h.tag for h in affirmed_hits}
    detected = [
        d for d in detected
        if d in affirmed_tags or d.replace("ISO/IEC ", "ISO ") in affirmed_tags or (d == "SOC 2 (type unspecified)" and "SOC 2" in affirmed_tags)
    ]

    matched_urls = {h.url for h in all_hits}
    is_verified, cert_pdfs = _has_verified_cert_evidence(_without_foreign_claims(docs), matched_urls)
    has_strong_cert = bool(soc2_t2 or iso27001)

    if has_strong_cert and is_verified:
        return _make_finding(
            check_cfg,
            "GREEN",
            f"Public pages and formal assurance evidence confirm {', '.join(detected)}.",
            all_hits,
            detected_items=detected,
            extra_urls=cert_pdfs,
        )
    if has_strong_cert and not is_verified:
        return _make_finding(
            check_cfg,
            "AMBER",
            f"Self-claimed {', '.join(detected)} stated in public web copy without a published certificate PDF, certificate number, certifying body/registrar, scope, or expiry date — request formal verification.",
            all_hits,
            detected_items=detected + ["Self-claimed (unverified)"],
            extra_urls=cert_pdfs,
        )
    return _make_finding(
        check_cfg,
        "AMBER",
        f"Partial or self-claimed assurance evidenced ({', '.join(detected)}); verified SOC 2 Type II or ISO/IEC 27001 certificate not confirmed.",
        all_hits,
        detected_items=detected,
        extra_urls=cert_pdfs,
    )


def eval_c02_data_residency(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"privacy|dpa|data[\s-]protection|data[\s-]processing|security|trust|gdpr"
    demote_url = r"iso[\s-]?9001|iso[\s-]?14001|iso[\s-]?45001|gas[\s-]safe|accessibility|gender"
    pref_cats = ("Privacy & DPA", "Trust & Security")
    residency = _find_hits(
        docs,
        r"\b(?:data\s+residency|region\s+pinning|eu\s+(?:data\s+)?residency|uk\s+(?:data\s+)?residency|"
        r"hosted\s+in\s+(?:the\s+)?(?:united\s+states|european\s+union|eu|us|uk|united\s+kingdom|aws|gcp)|"
        r"data\s+cent(?:re|er)s?\s+in\s+(?:the\s+)?(?:us|eu|europe|united\s+states|uk|united\s+kingdom))\b",
        "Data Residency",
        preferred_url_pattern=pref_url,
        demoted_url_pattern=demote_url,
        preferred_categories=pref_cats,
    )
    transfers = _find_hits(
        docs,
        r"\b(?:standard\s+contractual\s+clauses|sccs?|uk\s+(?:international\s+data\s+transfer\s+)?addendum|"
        r"idta|data\s+privacy\s+framework|eu[\s-]u\.?s\.?\s+data\s+privacy\s+framework|"
        r"cross[\s-]border\s+(?:data\s+)?transfer|international\s+(?:data\s+)?transfers?)\b",
        "Cross-Border Transfers",
        preferred_url_pattern=pref_url,
        demoted_url_pattern=demote_url,
        preferred_categories=pref_cats,
    )
    if residency and transfers:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public pages document hosting/data residency and lawful cross-border transfer mechanisms.",
            residency + transfers,
            detected_items=["Hosting/Residency", "Lawful Transfer Safeguards"],
        )
    if residency or transfers:
        found = "hosting/data residency" if residency else "cross-border transfer mechanisms"
        missing = "lawful transfer safeguards" if residency else "regional data residency options"
        return _make_finding(
            check_cfg,
            "AMBER",
            f"Public pages confirm {found}, but {missing} were not fully detailed.",
            residency + transfers,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c03_dpa_gdpr(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    # Strongly prefer Privacy Notice / DPA / GDPR pages; never cite ISO 9001/14001/45001 pages for C03
    pref_url = r"privacy[\s-]notice|privacy[\s-]policy|privacy|dpa|data[\s-]processing|data[\s-]protection|gdpr|legal|terms"
    demote_url = r"iso[\s-]?9001|iso[\s-]?14001|iso[\s-]?45001|iso[\s-]?50001|gas[\s-]safe|chas|constructionline|accessibility|gender|cookie"
    excl_non_privacy = r"iso[\s-]?9001|iso[\s-]?14001|iso[\s-]?45001|iso[\s-]?50001|gas-safe|constructionline"
    pref_cats = ("Privacy & DPA",)

    dpa = _find_hits(
        docs,
        r"\b(?:data\s+processing\s+(?:addendum|agreement)|\bdpa\b(?!\s*2018)|article\s+28\s+(?:of\s+the\s+)?(?:uk\s+)?gdpr)\b",
        "DPA",
        negative_pattern=r"\b(?:display\s+port|department\s+of)\b",
        preferred_url_pattern=pref_url,
        demoted_url_pattern=demote_url,
        preferred_categories=pref_cats,
        exclude_url_pattern=excl_non_privacy,
    )
    gdpr = _find_hits(
        docs,
        r"\b(?:uk\s+gdpr|general\s+data\s+protection\s+regulation|\bgdpr\b|data\s+protection\s+act\s+2018)\b",
        "GDPR/UK GDPR",
        preferred_url_pattern=pref_url,
        demoted_url_pattern=demote_url,
        preferred_categories=pref_cats,
        exclude_url_pattern=excl_non_privacy,
    )
    uk_gdpr = _find_hits(
        docs,
        r"\b(?:uk\s+gdpr|uk\s+(?:international\s+data\s+transfer\s+)?addendum|data\s+protection\s+act\s+2018|information\s+commissioner'?s\s+office|united\s+kingdom\s+data\s+protection)\b",
        "UK GDPR",
        preferred_url_pattern=pref_url,
        demoted_url_pattern=demote_url,
        preferred_categories=pref_cats,
        exclude_url_pattern=excl_non_privacy,
    )
    sccs = _find_hits(
        docs,
        r"\b(?:standard\s+contractual\s+clauses|sccs?)\b",
        "SCCs",
        preferred_url_pattern=pref_url,
        demoted_url_pattern=demote_url,
        preferred_categories=pref_cats,
        exclude_url_pattern=excl_non_privacy,
    )

    if dpa and (gdpr or sccs):
        parts = ["DPA"]
        if uk_gdpr:
            parts.append("UK GDPR")
        elif gdpr:
            parts.append("GDPR")
        if sccs:
            parts.append("SCCs")
        return _make_finding(
            check_cfg,
            "GREEN",
            f"Public legal pages confirm {', '.join(parts)} terms.",
            dpa + uk_gdpr + gdpr + sccs,
            detected_items=parts,
        )
    if dpa or gdpr:
        what = "a DPA" if dpa else ("UK GDPR / Data Protection Act 2018 compliance" if uk_gdpr else "GDPR compliance")
        return _make_finding(
            check_cfg,
            "AMBER",
            f"Public privacy/legal pages reference {what}, but a formal DPA or complete transfer clauses were not confirmed.",
            dpa + uk_gdpr + gdpr,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c04_breach_sla(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"dpa|privacy|data[\s-]processing|data[\s-]protection|security|terms"
    pref_cats = ("Privacy & DPA", "Trust & Security")
    numeric_hits = _find_hits(
        docs,
        r"(?:breach|security\s+incident|data\s+incident|unauthorized\s+access).{0,140}"
        r"(?:within\s+)?(\d{1,3})\s*(?:hours?|hrs?)|"
        r"(?:within\s+)?(\d{1,3})\s*(?:hours?|hrs?).{0,140}"
        r"(?:notify|notification|breach|security\s+incident)",
        "Numeric Breach SLA",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    if numeric_hits:
        hours_found: list[int] = []
        for h in numeric_hits:
            for m in re.finditer(r"\b(\d{1,3})\s*(?:hours?|hrs?)\b", h.snippet, re.IGNORECASE):
                val = int(m.group(1))
                if 1 <= val <= 240:
                    hours_found.append(val)
        if hours_found:
            sla_hours = min(hours_found)
            if sla_hours <= 72:
                return _make_finding(
                    check_cfg,
                    "GREEN",
                    f"Public terms specify a security/breach notification SLA of {sla_hours} hours (within 72h threshold).",
                    numeric_hits,
                    detected_items=[f"{sla_hours}h SLA"],
                )
            return _make_finding(
                check_cfg,
                "RED",
                f"Public breach notification timeframe ({sla_hours} hours) exceeds the 72-hour threshold.",
                numeric_hits,
                detected_items=[f"{sla_hours}h SLA"],
            )

    undue_delay = _find_hits(
        docs,
        r"(?:personal\s+data\s+breach|security\s+(?:incident|breach)).{0,140}"
        r"(?:without\s+undue\s+delay|promptly|as\s+soon\s+as\s+(?:practicable|possible))|"
        r"(?:notify\s+(?:you|customer)s?).{0,90}(?:without\s+undue\s+delay|promptly).{0,90}"
        r"(?:breach|security\s+incident)",
        "Undue Delay Breach Notice",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    if undue_delay:
        return _make_finding(
            check_cfg,
            "AMBER",
            "Public terms commit to breach notification 'without undue delay' / promptly, but no numeric hour SLA was specified.",
            undue_delay,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c05_sso_mfa_rbac(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"security|trust|enterprise|docs|dpa|privacy|help|auth"
    pref_cats = ("Trust & Security", "Certifications & ISO")
    # Require authentic IAM/login context for bare "SSO" so random acronyms or PDF noise never false-positive
    sso = _find_hits(
        docs,
        r"\b(?:saml(?:\s*2\.0)?|single\s+sign[\s-]on|oidc|openid\s+connect)\b|"
        r"(?:login|sign[\s-]in|authentication|identity|okta|entra|azure\s+ad|workspace|enterprise|account|mfa|2fa|scim|access\s+control).{0,70}\bsso\b|"
        r"\bsso\b.{0,70}(?:login|sign[\s-]in|authentication|identity|okta|entra|azure\s+ad|workspace|enterprise|account|mfa|2fa|scim|provisioning)",
        "SSO",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    mfa = _find_hits(
        docs,
        r"\b(?:multi[\s-]factor\s+authentication|\bmfa\b|two[\s-]factor\s+authentication|\b2fa\b)\b",
        "MFA",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    rbac = _find_hits(
        docs,
        r"\b(?:role[\s-]based\s+access\s+control|\brbac\b|granular\s+(?:role|permission)s?|scim\s+(?:provisioning)?)\b",
        "RBAC/SCIM",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )

    found_labels: list[str] = []
    hits: list[EvidenceHit] = []
    if sso:
        found_labels.append("SSO (SAML/OIDC)")
        hits.extend(sso)
    if mfa:
        found_labels.append("MFA/2FA")
        hits.extend(mfa)
    if rbac:
        found_labels.append("RBAC/SCIM")
        hits.extend(rbac)

    if len(found_labels) >= 2 and sso:
        return _make_finding(
            check_cfg,
            "GREEN",
            f"Public security pages confirm {', '.join(found_labels)}.",
            hits,
            detected_items=found_labels,
        )
    if found_labels:
        return _make_finding(
            check_cfg,
            "AMBER",
            f"Public pages confirm {', '.join(found_labels)}, but full SSO + MFA + RBAC coverage was not confirmed.",
            hits,
            detected_items=found_labels,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c06_encryption(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"security|trust|dpa|privacy|docs|whitepaper"
    pref_cats = ("Trust & Security", "Privacy & DPA")
    transit = _find_hits(
        docs,
        r"(?:encrypt(?:ed|ion)\s+in\s+transit|\btls\s*1\.[23]\b|\btlsv1\.[23]\b|\bhttps\b.{0,50}encrypt)",
        "Encryption in Transit",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    tls_probe_hits = [
        EvidenceHit(
            url=d.final_url,
            snippet=clip_snippet(d.extracted_text),
            tag="Live TLS Inspection",
            category=d.category,
            relevance=10,
        )
        for d in docs
        if d.discovery_source == "tls_probe"
        and any(v in d.extracted_text for v in ("TLSv1.3", "TLSv1.2"))
    ]
    at_rest = _find_hits(
        docs,
        r"(?:encrypt(?:ed|ion)\s+at\s+rest|\baes[\s-]?256\b|customer[\s-]managed\s+(?:encryption\s+)?keys|\bcmek\b)",
        "Encryption at Rest",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    both_same = _find_hits(
        docs,
        r"encrypt(?:ed|ion)\s+(?:both\s+)?in\s+transit\s+and\s+at\s+rest|at\s+rest\s+and\s+in\s+transit",
        "Transit & Rest",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )

    transit_hits = transit or tls_probe_hits
    if both_same or (transit_hits and at_rest):
        hits = both_same + transit + at_rest + tls_probe_hits
        items = ["In Transit (TLS)", "At Rest (AES-256/Encrypted)"]
        if tls_probe_hits:
            items.append("Live TLS Verified")
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public security pages (and live TLS check where run) confirm encryption both in transit and at rest.",
            hits,
            detected_items=items,
        )
    if transit_hits or at_rest:
        if transit_hits and not at_rest:
            msg = (
                "Live TLS/HTTPS inspection confirms encryption in transit, but encryption at rest was not explicitly stated in fetched public pages."
                if (tls_probe_hits and not transit)
                else "Public pages confirm encryption in transit, but encryption at rest was not explicitly stated."
            )
            return _make_finding(
                check_cfg,
                "AMBER",
                msg,
                transit_hits,
                detected_items=["In Transit (Live TLS Verified)" if tls_probe_hits else "In Transit"],
            )
        return _make_finding(
            check_cfg,
            "AMBER",
            "Public pages confirm encryption at rest, but in-transit encryption was not explicitly verified.",
            at_rest,
            detected_items=["At Rest"],
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c07_bcp_dr_uptime(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"business[\s-]continuity|bcp|disaster|resilience|status|security|trust|esg|iso[\s-]?22301|annual[\s-]report|dpa"
    pref_cats = ("Resilience & Status", "Trust & Security", "Certifications & ISO")
    bcp_dr = _find_hits(
        docs,
        r"\b(?:business\s+continuity|disaster\s+recovery|\bbcp\b|\bdrp\b|\brto\b|\brpo\b|"
        r"recovery\s+time\s+objective|recovery\s+point\s+objective|"
        r"multi[\s-]az|automated\s+backups?|point[\s-]in[\s-]time\s+recovery|failover)\b",
        "BCP/DR",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    uptime_sla = _find_hits(
        docs,
        r"(?:\b99\.\d{1,2}%\s*(?:uptime|availability|sla)?|\buptime\s+sla\b|\bservice\s+level\s+agreement\b.{0,80}(?:uptime|availability))",
        "Uptime SLA",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    status_api_hits = [
        EvidenceHit(
            url=d.final_url,
            snippet=clip_snippet(d.extracted_text),
            tag="Live Statuspage API",
            category=d.category,
            relevance=26,
        )
        for d in docs
        if d.discovery_source == "statuspage_api"
    ]
    status_pages = status_api_hits + [
        EvidenceHit(
            url=d.final_url,
            snippet=clip_snippet(f"Live public status page fetched ({d.title or d.final_url}): {d.extracted_text[:180]}"),
            tag="Status Page",
            category=d.category,
            relevance=18,
        )
        for d in docs
        if d.discovery_source != "statuspage_api"
        and d.category == "Resilience & Status"
        and any(k in d.final_url.lower() for k in ("status.", "/status", "statuspage", "instatus", "betterstack"))
    ]

    if bcp_dr and (uptime_sla or status_pages):
        detected = ["BCP/DR"]
        if uptime_sla:
            detected.append("Uptime SLA")
        if status_pages:
            detected.append("Public Status Page")
        return _make_finding(
            check_cfg,
            "GREEN",
            f"Public pages confirm {', '.join(detected)}.",
            bcp_dr + uptime_sla + status_pages,
            detected_items=detected,
        )
    if bcp_dr or uptime_sla or status_pages:
        detected = []
        if bcp_dr:
            detected.append("BCP/DR disclosures")
        if uptime_sla:
            detected.append("uptime SLA mention")
        if status_pages:
            detected.append("live public status page")
        return _make_finding(
            check_cfg,
            "AMBER",
            f"Partial resilience evidence found ({', '.join(detected)}); full BCP/DR testing and RTO/RPO targets not confirmed.",
            bcp_dr + uptime_sla + status_pages,
            detected_items=detected,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c08_vdp_security_txt(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    sec_txt = [
        EvidenceHit(
            url=d.final_url,
            snippet=clip_snippet(" | ".join(line for line in d.extracted_text.splitlines()[:4] if line.strip())),
            tag="security.txt",
            category=d.category,
            relevance=25,
        )
        for d in docs
        if d.final_url.lower().endswith("/.well-known/security.txt")
    ]
    bounty = _find_hits(
        docs,
        r"\b(?:bug\s+bounty|hackerone|bugcrowd|intigriti|synack|responsible\s+disclosure|"
        r"coordinated\s+vulnerability\s+disclosure|vulnerability\s+disclosure\s+(?:policy|program(?:me)?))\b",
        "VDP / Bug Bounty",
        preferred_url_pattern=r"security|vulnerability|bounty|trust|compliance",
        preferred_categories=("Vulnerability & Advisories", "Trust & Security"),
    )
    sec_contact = _find_hits(
        docs,
        r"(?:report\s+(?:a\s+)?(?:security\s+)?vulnerabilit|security@[a-z0-9.-]+\.[a-z]{2,})",
        "Security Reporting Contact",
        preferred_url_pattern=r"security|vulnerability|trust",
    )

    detected: list[str] = []
    hits: list[EvidenceHit] = []
    gh_sec_hits = [
        EvidenceHit(
            url=d.final_url,
            snippet=clip_snippet(" | ".join(line for line in d.extracted_text.splitlines()[:4] if line.strip())),
            tag="GitHub SECURITY.md",
            category=d.category,
            relevance=24,
        )
        for d in docs
        if d.discovery_source == "github_security_md"
    ]
    bb_links = extract_bug_bounty_links(docs)
    if sec_txt:
        detected.append("RFC 9116 security.txt")
        hits.extend(sec_txt)
    if gh_sec_hits:
        detected.append("GitHub SECURITY.md")
        hits.extend(gh_sec_hits)
    if bounty:
        detected.append("VDP / Bug Bounty")
        hits.extend(bounty)
    for bb in bb_links[:2]:
        lbl = f"{bb['platform']} Bug Bounty"
        if lbl not in detected:
            detected.append(lbl)

    if sec_txt and bounty:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme.",
            hits,
            detected_items=detected,
        )
    if sec_txt or bounty or gh_sec_hits:
        return _make_finding(
            check_cfg,
            "GREEN",
            f"Public disclosure channel verified ({', '.join(detected)}).",
            hits,
            detected_items=detected,
        )
    if sec_contact:
        return _make_finding(
            check_cfg,
            "AMBER",
            "A security reporting contact was found, but no /.well-known/security.txt or full VDP/bug bounty programme was confirmed.",
            sec_contact,
            detected_items=["Security Contact"],
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c09_public_breach_cve(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    nvd_docs = [d for d in docs if "services.nvd.nist.gov" in d.final_url.lower()]
    advisory_hits = _find_hits(
        docs,
        r"\b(?:security\s+advisor(?:y|ies)|cve-\d{4}-\d{4,7}|data\s+breach\s+(?:notice|update|disclosure))\b",
        "Public Advisory / CVE",
    )
    non_nvd_adv = [h for h in advisory_hits if "services.nvd.nist.gov" not in h.url.lower()]

    if nvd_docs:
        nd = nvd_docs[0]
        matched_cves = nd.pdf_metadata.get("matched_cves", []) if isinstance(nd.pdf_metadata, dict) else []
        nvd_hit = EvidenceHit(
            url=nd.final_url,
            snippet=clip_snippet(nd.extracted_text.splitlines()[0] if nd.extracted_text else ""),
            tag="NVD CVE API",
            category=nd.category,
            relevance=20,
        )
        if matched_cves:
            critical = [c for c in matched_cves if c.get("severity") == "CRITICAL"]
            cve_ids = [c["id"] for c in matched_cves[:4]]
            detail_line = nd.extracted_text.splitlines()[1] if len(nd.extracted_text.splitlines()) > 1 else nd.extracted_text
            detail_hit = EvidenceHit(
                url=nd.final_url,
                snippet=clip_snippet(detail_line),
                tag="Matched CVE",
                category=nd.category,
                relevance=25,
            )
            if critical:
                return _make_finding(
                    check_cfg,
                    "AMBER",
                    f"Live NVD lookup matched {len(matched_cves)} product CVE(s) including CRITICAL ({', '.join(cve_ids)}); confirm patch status.",
                    [detail_hit, nvd_hit] + non_nvd_adv,
                    detected_items=cve_ids,
                )
            return _make_finding(
                check_cfg,
                "AMBER",
                f"Live NVD lookup matched {len(matched_cves)} product CVE(s) ({', '.join(cve_ids)}); verify remediation and affected versions.",
                [detail_hit, nvd_hit] + non_nvd_adv,
                detected_items=cve_ids,
            )
        return _make_finding(
            check_cfg,
            "GREEN",
            "Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor).",
            [nvd_hit] + non_nvd_adv,
            detected_items=["0 matched NVD CVEs"],
        )

    if non_nvd_adv:
        return _make_finding(
            check_cfg,
            "AMBER",
            "Public security advisory or CVE reference found on vendor pages; verify full 24-month breach/CVE history.",
            non_nvd_adv,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c10_retention_deletion(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    cookie_neg = r"\b(?:cookies?|browser\s+cache|advertising\s+pixels?)\b"
    pref_url = r"privacy|dpa|data[\s-]protection|data[\s-]processing|retention|terms"
    pref_cats = ("Privacy & DPA",)
    concrete_retention = _find_hits(
        docs,
        r"(?:retain(?:ed|s|ing)?|delet(?:e|ed|ion)|eras(?:e|ed|ure)|purge(?:d)?).{0,100}"
        r"(?:within\s+\d+\s*(?:days?|months?)|for\s+(?:up\s+to\s+)?\d+\s*(?:days?|months?|years?)|"
        r"upon\s+termination|after\s+(?:account\s+)?deletion|customer\s+(?:request|data))",
        "Retention & Deletion Schedule",
        negative_pattern=cookie_neg,
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    deletion_right = _find_hits(
        docs,
        r"\b(?:delete\s+your\s+(?:account|data|content|workspace)|right\s+to\s+(?:erasure|deletion)|"
        r"return\s+or\s+delet(?:e|ion)\s+of\s+(?:customer|personal)\s+data)\b",
        "Deletion Rights",
        negative_pattern=cookie_neg,
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )

    if concrete_retention and deletion_right:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public policies specify customer data retention periods and deletion/erasure timelines.",
            concrete_retention + deletion_right,
        )
    if concrete_retention:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public policies document customer data retention and deletion timelines.",
            concrete_retention,
        )
    if deletion_right:
        return _make_finding(
            check_cfg,
            "AMBER",
            "Customer deletion rights are stated, but concrete retention schedules and backup purge timelines were not confirmed.",
            deletion_right,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c11_subprocessors(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"sub[\s-]?processor|dpa|privacy|trust|legal"
    pref_cats = ("Subprocessors", "Privacy & DPA")
    subproc_list = _find_hits(
        docs,
        r"\b(?:sub[\s-]?processors?)\b.{0,120}(?:list|amazon\s+web\s+services|aws|google\s+cloud|cloudflare|stripe|datadog|snowflake|microsoft\s+azure|below|following)|"
        r"(?:list\s+of|current|our)\s+sub[\s-]?processors?\b",
        "Subprocessor Register",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    change_notice = _find_hits(
        docs,
        r"(?:sub[\s-]?processors?).{0,160}(?:days?\s+(?:prior\s+|advance\s+)?notice|subscribe|notification|notify|object(?:ion)?)|"
        r"(?:advance\s+notice|prior\s+(?:written\s+)?notice|subscribe\s+to\s+updates|right\s+to\s+object).{0,140}sub[\s-]?processors?",
        "Change Notice / Objection",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    named_sp = extract_named_subprocessors(docs)
    named_names = [x["name"] for x in named_sp.get("all", [])]
    named_note = (
        f" Named subprocessors identified ({len(named_names)}): {', '.join(named_names[:6])}"
        + ("…" if len(named_names) > 6 else ".")
        if named_names
        else ""
    )
    if subproc_list and change_notice:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public subprocessor register and advance change-notification / objection process are documented." + named_note,
            change_notice + subproc_list,
            detected_items=["Public Register", "Change Notice"] + named_names[:6],
        )
    if subproc_list or change_notice:
        what = "a public subprocessor list" if subproc_list else "subprocessor change-notice terms"
        missing = "advance change-notice/objection timelines" if subproc_list else "an accessible subprocessor list"
        return _make_finding(
            check_cfg,
            "AMBER",
            f"Public pages evidence {what}, but {missing} were not confirmed." + named_note,
            subproc_list + change_notice,
            detected_items=named_names[:6],
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c12_model_training(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    non_ai_neg = (
        r"\b(?:employee|staff|workforce|security\s+awareness|annual|onboarding)\s+training\b|"
        r"\byou\s+(?:may|shall|must|will|agree)\s+not\s+use\b|\bcompeting\s+(?:ai\s+)?model\b"
    )
    pref_url = r"ai|enterprise[\s-]privacy|privacy|trust|subprocessor|dpa"
    pref_cats = ("AI Governance", "Privacy & DPA", "Trust & Security")
    no_train_default = _find_hits(
        docs,
        r"(?:do\s+not|does\s+not|never|will\s+not|won't|not\s+use|not\s+used)\b.{0,90}"
        r"\btrain(?:ing)?\b.{0,70}\b(?:models?|ai|llm|foundation\s+models?|machine\s+learning)\b|"
        r"(?:business|enterprise|api|commercial|customer|your)\s+(?:data|content|inputs?|prompts?|outputs?).{0,80}"
        r"(?:never|not)\s+(?:be\s+)?used\s+to\s+train|"
        r"\bno\s+(?:ai\s+)?model\s+training\s+on\s+(?:customer|your|user)\s+(?:data|content)\b",
        "No Training by Default",
        negative_pattern=non_ai_neg,
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    opt_out = _find_hits(
        docs,
        r"(?:opt[\s-]?out\s+of\s+(?:model\s+)?training|model\s+training\s+opt[\s-]?out|"
        r"unless\s+you\s+(?:explicitly\s+)?opt[\s-]?in|privacy\s+mode.{0,80}train)",
        "Training Opt-Out / Control",
        negative_pattern=non_ai_neg,
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    may_train = _find_hits(
        docs,
        r"(?:may\s+use|we\s+use)\s+(?:your\s+)?(?:content|data|inputs?|prompts?).{0,80}to\s+train\s+(?:our\s+)?(?:ai|models?)",
        "Trains on Customer Data",
        negative_pattern=non_ai_neg,
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )

    if no_train_default:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public pages explicitly state business/API/customer data is not used to train AI models by default.",
            no_train_default + opt_out,
        )
    if opt_out:
        return _make_finding(
            check_cfg,
            "AMBER",
            "Public pages describe model-training opt-out or privacy-mode controls; verify default posture on target tier.",
            opt_out,
        )
    if may_train:
        return _make_finding(
            check_cfg,
            "RED",
            "Public terms indicate customer content may be used to train AI models without a clear default commercial exclusion.",
            may_train,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c13_zdr(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"ai|enterprise[\s-]privacy|privacy|trust|subprocessor|security"
    pref_cats = ("AI Governance", "Trust & Security", "Privacy & DPA")
    zdr_yes = _find_hits(
        docs,
        r"\b(?:zero[\s-]data[\s-]retention|\bzdr\b|zero\s+retention\s+(?:agreement|policy|mode|option)|"
        r"(?:do\s+not|does\s+not|never)\s+(?:store|retain|log)\s+(?:your\s+)?(?:prompts?|inputs?|outputs?|code|api\s+(?:requests?|data)))\b",
        "ZDR Confirmed",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    zdr_partial = _find_hits(
        docs,
        r"(?:retain(?:ed|s)?\s+(?:api\s+)?(?:inputs?|outputs?|prompts?|logs?)\s+for\s+(?:up\s+to\s+)?(?:30|14|7)\s+days?.{0,80}(?:abuse|trust|safety|monitoring))",
        "Short-Lived Abuse-Monitoring Retention",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )

    if zdr_yes:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public documentation confirms Zero-Data-Retention (ZDR) or non-persistence of AI prompts/inputs.",
            zdr_yes,
        )
    if zdr_partial:
        return _make_finding(
            check_cfg,
            "AMBER",
            "Public docs mention short-lived abuse-monitoring retention for AI inputs/outputs; confirm ZDR addendum eligibility.",
            zdr_partial,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c14_tool_permissions(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    granular = _find_hits(
        docs,
        r"\b(?:read[\s-]only\s+(?:access|mode|permission|scope|token)|read\s+(?:and|vs\.?|or)\s+write\s+(?:permissions?|scopes?|access)|"
        r"granular\s+(?:oauth\s+)?(?:scopes?|permissions?)|least[\s-]privilege\s+(?:access|permissions?|scopes?)|"
        r"scoped\s+(?:api\s+)?(?:keys?|tokens?))\b",
        "Granular Read/Write Permissions",
    )
    basic_perms = _find_hits(
        docs,
        r"\b(?:oauth\s+(?:2\.0\s+)?scopes?|api\s+token\s+permissions?|connector\s+permissions?|integration\s+permissions?)\b",
        "Integration Permissions",
    )
    if granular:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public docs confirm granular or read-vs-write permission scoping for tools, tokens, or connectors.",
            granular,
        )
    if basic_perms:
        return _make_finding(
            check_cfg,
            "AMBER",
            "OAuth or integration permissions are referenced, but strict read-vs-write scoping for agentic actions was not detailed.",
            basic_perms,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c15_prompt_injection(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    aup_neg = r"\byou\s+(?:may|shall|must|agree)\s+not\b|\bnot\s+attempt\s+to\b|\bacceptable\s+use\b"
    pi_defence = _find_hits(
        docs,
        r"(?:protect(?:s|ing|ion)?|defend(?:s|ing)?|mitigat(?:e|es|ing|ion)|guard(?:rail)?s?|prevent(?:s|ing)?|isolat(?:e|es|ing|ion))"
        r".{0,90}\b(?:prompt[\s-]injection|indirect\s+prompt\s+injection)\b|"
        r"\b(?:prompt[\s-]injection|indirect\s+prompt\s+injection)\b.{0,90}"
        r"(?:defen[cs]e|mitigat|protect|guardrail|detect|filter|boundar|sandbox)|"
        r"\b(?:instruction\s+hierarchy|sandbox(?:ed|ing)\s+(?:execution|environment|tool)|"
        r"untrusted\s+(?:data|content|input).{0,80}(?:isolat|sandbox|boundar|mitigat))\b",
        "Prompt-Injection / Sandboxing",
        negative_pattern=aup_neg,
    )
    if pi_defence:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public docs describe prompt-injection defences, instruction hierarchy, or sandboxed execution boundaries.",
            pi_defence,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c16_hitl(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    hitl = _find_hits(
        docs,
        r"\b(?:human[\s-]in[\s-]the[\s-]loop|\bhitl\b|approval\s+(?:gate|workflow|step)s?.{0,80}(?:action|agent|tool|execute|run|write)|"
        r"(?:require|requires|requiring)\s+(?:human|user|explicit)\s+(?:approval|confirmation)\s+before\s+(?:running|executing|performing|sending))\b",
        "Human-in-the-Loop Approval",
    )
    if hitl:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public docs confirm human-in-the-loop approval or user confirmation gates before executing actions.",
            hitl,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c17_audit_logs(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    rich_audit = _find_hits(
        docs,
        r"\b(?:audit\s+logs?|audit\s+logging).{0,120}(?:siem|splunk|datadog|export|stream(?:ing)?|api|immutable|events?|actions?)|"
        r"(?:siem|splunk|datadog).{0,100}\baudit\s+logs?\b",
        "Audit Logs + Export/SIEM",
    )
    basic_audit = _find_hits(
        docs,
        r"\b(?:audit\s+logs?|audit\s+trail|activity\s+logs?)\b",
        "Audit Logs",
    )
    if rich_audit:
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public security docs confirm exportable or SIEM-integrated audit logging for user/API actions.",
            rich_audit,
        )
    if basic_audit:
        return _make_finding(
            check_cfg,
            "AMBER",
            "Audit or activity logging is mentioned, but autonomous/agentic action coverage and SIEM export were not fully detailed.",
            basic_audit,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c18_llm_chaining(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    named_providers = _find_hits(
        docs,
        r"(?:ai\s+(?:features?|models?|sub[\s-]?processors?|providers?|inference)|llm|large\s+language\s+model|powered\s+by|zero\s+data\s+retention\s+agreed\s+with).{0,140}"
        r"\b(?:openai|anthropic|claude|google\s+(?:cloud|vertex|gemini)|aws\s+bedrock|amazon\s+bedrock|azure\s+openai|cohere|mistral|fireworks)\b|"
        r"\b(?:aws\s+bedrock|amazon\s+bedrock|google\s+vertex|azure\s+openai)\b.{0,120}(?:sub[\s-]?processor|model\s+provider|ai\s+feature|zero\s+data\s+retention)|"
        r"\b(?:openai|anthropic)\b.{0,100}\b(?:model\s+provider|llm\s+provider|ai\s+sub[\s-]?processor|zero\s+data\s+retention\s+sub[\s-]?processor)\b",
        "Named AI/LLM Providers",
    )
    first_party = _find_hits(
        docs,
        r"(?:first[\s-]party\s+(?:models?|hosting)|hosted\s+directly\s+by\s+(?:openai|anthropic)|we\s+build\s+and\s+host\s+our\s+own\s+(?:ai\s+)?models)",
        "First-Party Model Hosting",
    )
    generic_third_party = _find_hits(
        docs,
        r"\b(?:third[\s-]party\s+(?:ai|llm|model)\s+(?:providers?|services?|sub[\s-]?processors?))\b",
        "Generic Third-Party AI Providers",
    )

    named_sp = extract_named_subprocessors(docs)
    ai_sp = named_sp.get("ai", [])
    ai_table_hits = [
        EvidenceHit(
            url=item["source_url"],
            snippet=f"Named AI/LLM subprocessor disclosed in public subprocessor register: {item['name']}.",
            tag="Named AI Subprocessor",
            category="Subprocessors",
            relevance=22,
        )
        for item in ai_sp
    ]
    ai_names = [x["name"] for x in ai_sp]
    if named_providers or first_party or ai_table_hits:
        suffix = f" Named AI subprocessors: {', '.join(ai_names[:5])}." if ai_names else ""
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public docs explicitly disclose downstream AI/LLM model providers or confirm first-party model hosting." + suffix,
            named_providers + first_party + ai_table_hits,
            detected_items=ai_names[:6],
        )
    if generic_third_party:
        return _make_finding(
            check_cfg,
            "AMBER",
            "Third-party AI/LLM providers are referenced generally without naming exact models or downstream ZDR terms.",
            generic_third_party,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


EVALUATOR_DISPATCH = {
    "C01": eval_c01_iso_attestations,
    "C02": eval_c02_data_residency,
    "C03": eval_c03_dpa_gdpr,
    "C04": eval_c04_breach_sla,
    "C05": eval_c05_sso_mfa_rbac,
    "C06": eval_c06_encryption,
    "C07": eval_c07_bcp_dr_uptime,
    "C08": eval_c08_vdp_security_txt,
    "C09": eval_c09_public_breach_cve,
    "C10": eval_c10_retention_deletion,
    "C11": eval_c11_subprocessors,
    "C12": eval_c12_model_training,
    "C13": eval_c13_zdr,
    "C14": eval_c14_tool_permissions,
    "C15": eval_c15_prompt_injection,
    "C16": eval_c16_hitl,
    "C17": eval_c17_audit_logs,
    "C18": eval_c18_llm_chaining,
}



PRIMARY_DISCOVERY_SOURCES = frozenset(
    {"tls_probe", "dns_doh", "statuspage_api", "nvd_api", "uk_ico_register", "companies_house"}
)


def _infer_provenance(finding: CheckFinding, source_docs: list[FetchedDocument]) -> str:
    """Classify evidence confidence tier: Verified Primary | Stated Policy | Self-Claimed."""
    for d in source_docs:
        if d.discovery_source in PRIMARY_DISCOVERY_SOURCES:
            return "Verified Primary"
        if d.is_pdf and d.category == "Certifications & ISO":
            return "Verified Primary"
        if any(
            tok in (d.platform_tag or "").lower()
            for tok in ("trust centre", "ico register", "companies house", "statuspage api")
        ):
            return "Verified Primary"
    low_sum = finding.summary.lower()
    if "vendor publicly states it does not" in low_sum or "as planned or in progress, not currently held" in low_sum:
        # A public statement of non-certification is the vendor's own stated position, not a self-claim of assurance.
        return "Stated Policy"
    if "self-claimed" in low_sum or "[roadmap guard]" in low_sum or "[negation guard]" in low_sum:
        return "Self-Claimed"
    return "Stated Policy"


def evaluate_all_checks(
    rubric: dict[str, Any],
    documents: list[FetchedDocument],
    ai_applicable: bool = True,
) -> list[CheckFinding]:
    """Evaluate all 18 rubric checks strictly from live-fetched HTTP 200 public documents."""
    usable = _usable_docs(documents)
    freshness_by_url = {f['url']: f for f in extract_policy_freshness(usable)}
    findings: list[CheckFinding] = []

    for check_cfg in rubric["checks"]:
        cid = check_cfg["id"]
        if bool(check_cfg.get("ai_only", False)) and not ai_applicable:
            findings.append(_na_finding(check_cfg))
            continue

        fn = EVALUATOR_DISPATCH.get(cid)
        if fn is None:
            findings.append(_ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"]))
            continue

        finding = fn(check_cfg, usable)

        if finding.status in ("GREEN", "AMBER", "RED"):
            usable_by_url = {d.final_url: d for d in usable}
            verified_urls = [u for u in finding.source_urls if u in usable_by_url]
            if not verified_urls or not finding.evidence_snippet.strip():
                finding = _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])
            else:
                finding.source_urls = verified_urls
                finding.provenance = _infer_provenance(finding, [usable_by_url[u] for u in verified_urls])
                fresh_notes = [freshness_by_url[u] for u in verified_urls if u in freshness_by_url]
                if fresh_notes:
                    # Prefer flagging a stale policy if any cited source is stale; else show newest date
                    stale_one = next((fn for fn in fresh_notes if fn["stale"]), None)
                    chosen = stale_one or fresh_notes[0]
                    if chosen["stale"]:
                        finding.freshness_note = (
                            f"Stale policy warning: last updated {chosen['date_iso']} ({chosen['age_months']} months ago; >24m)"
                        )
                    else:
                        finding.freshness_note = (
                            f"Policy dated {chosen['date_iso']} ({chosen['age_months']} mo ago)"
                        )
        else:
            finding.source_urls = []
            finding.evidence_snippet = ""
            finding.provenance = "N/A" if finding.status == "N/A" else "Ask Vendor"

        findings.append(finding)

    return findings
