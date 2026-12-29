"""High-precision, evidence-backed evaluator for the TPRM & AI/Agentic checks."""

from __future__ import annotations

from dataclasses import dataclass, replace
import functools
import re
from typing import Any

from . import assurance as A
from . import attribution
from .collector import is_garbled_text_line
from .discovery import (
    REFERENCE,
    SUBPROCESSOR_CATALOGUE,
    extract_bug_bounty_links,
    extract_named_subprocessors,
    extract_policy_freshness,
)
from .models import CheckFinding, FetchedDocument

_CTX = REFERENCE["context_terms"]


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


@functools.lru_cache(maxsize=128)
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
    out = []
    for d in documents:
        if not d.usable_for_evidence or (d.pdf_metadata or {}).get("foreign_certificate"):
            continue
        if d.discovery_source not in A.PROBE_SOURCES and not d.is_pdf and attribution.excluded_page(d.final_url, d.title):
            continue
        if d.discovery_source not in A.PROBE_SOURCES and d.discovery_source not in ("homepage", "extra_url") and not d.is_pdf and not d.platform_tag \
                and not re.search(r"/(?:blog|help|support|docs)/", d.final_url) and A.not_assurance_page(d, attribution.names_from_url(d.final_url)):
            continue
        if d.is_pdf and d.pdf_metadata.get("text_extractor") in ("pypdf", "pdftotext") and d.extracted_text:
            d = replace(d, extracted_text=A._reflow_keep(d.extracted_text))
        out.append(d)
    return out


def _own_claim_candidates(doc: FetchedDocument, regex: re.Pattern, neg_regex: re.Pattern | None) -> list[tuple[str, str]]:
    """Certification mentions that are about the supplier itself."""
    if doc.pdf_metadata.get("foreign_certificate") or not regex.search(doc.extracted_text):
        return []
    context = attribution.page_context(doc.final_url)
    if context == "register":
        return []
    names = attribution.names_from_url(doc.final_url)
    sents = attribution.sentences(doc.extracted_text)
    found: list[tuple[str, str]] = []
    own = lambda w: any(n in w.lower() or n.replace(" ", "") in w.lower().replace(" ", "") for n in names)
    hosts = attribution.host_names(doc.extracted_text, own) if names else set()
    dc = attribution.dc_by_provider(doc.extracted_text)
    for i, sent in enumerate(sents):
        matches = [m for m in regex.finditer(sent) if not attribution.foreign_claim(sent, m.start(), m.end())
                   and not attribution.held_by_host(sent[:m.start()], hosts, own) and not (dc and attribution.own_dc_claim(sent[:m.start()]))
                   and not (names and attribution.other_host(sent[:m.start()], lambda w: w.lower().removesuffix("'s") in names))]
        if not matches or len(sent) < 15 or is_garbled_text_line(sent):
            continue
        if neg_regex and neg_regex.search(sent):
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
        if doc.pdf_metadata.get("foreign_certificate"):
            continue
        if not doc.extracted_text or not any_cert.search(doc.extracted_text):
            cleaned.append(doc)
            continue
        sents = attribution.sentences(doc.extracted_text)
        names = attribution.names_from_url(doc.final_url)
        own = lambda w, names=names: any(n in w.lower() or n.replace(" ", "") in w.lower().replace(" ", "") for n in names)
        hosts = attribution.host_names(doc.extracted_text, own) if names else set()
        dc = attribution.dc_by_provider(doc.extracted_text)
        kept = [s for s in sents if not ((m := any_cert.search(s)) and (attribution.foreign_claim(s, m.start(), m.end()) or dc and attribution.own_dc_claim(s[:m.start()])
                                                                         or attribution.held_by_host(s[:m.start()], hosts, own)))]
        cleaned.append(doc if len(kept) == len(sents) else replace(doc, extracted_text="\n".join(kept)))
    return cleaned


# Sentences that ask, quote a customer, or teach the reader are not statements about the control.
_NOT_EVIDENCE = re.compile(
    r"^(?:step\s+\d+|tip:|tutorial\b|example:|e\.g\.|click\s|how\s+to\s|learn\s+how\s|what\s+is\s|in\s+this\s+(?:guide|article|tutorial|post)\b)|"
    r"[\"”]\s*[-–—]\s*[A-Z]\w+|^[-–—]\s*[A-Z][a-z]+\s+[A-Z][a-z]+,\s", re.IGNORECASE)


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
                if not m or (neg_regex and neg_regex.search(sent)):
                    continue
                if attribution.is_question(sent) or _NOT_EVIDENCE.search(sent):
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


def _affirmed(hits: list[EvidenceHit]) -> list[EvidenceHit]:
    return [h for h in hits if h.polarity == "affirmed"]


def _supporting_hits(*groups: list[EvidenceHit]) -> list[EvidenceHit]:
    """Keep the best affirmed source per requirement within the three-URL limit."""
    selected = []
    for group in groups:
        best = next((hit for hit in group if hit.polarity == "affirmed"), None)
        if best is None:
            return []
        selected.append(best)
    return selected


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
            elif has_roadmap:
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
            r"(?:we\s+are|is)\s+(?:a|the|your)\s+data\s+processor\s+(?:for|of|in\s+respect))\b",
        ),
        (
            "Resident, tenant, patient, vulnerable customer, or employee personal data processing declared",
            r"\b(?:residents?'?\s+personal\s+data|tenants?'?\s+personal\s+data|patients?'?\s+personal\s+data|"
            r"vulnerable\s+(?:customer|resident|tenant|occupier)s?.{0,80}(?:data|information)|"
            r"(?:collect|process|hold|store).{0,80}(?:personal\s+data\s+(?:of|about|relating\s+to)\s+(?:residents?|tenants?|patients?|homeowners?|employees?)|"
            r"(?:residents?|tenants?|patients?|service\s+users?),?\s+(?:and\s+|or\s+)?(?:customers?|tenants?|carers?|employees?|staff)[^.]{0,40})|personal\s+(?:data|information)\s+(?:of|about|relating\s+to|concerning)\s+(?:our\s+)?(?:residents?|tenants?|patients?|service\s+users?))\b",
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

    registrar_re = re.compile(REFERENCE["auditors"], re.IGNORECASE)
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
        if doc.discovery_source in A.PROBE_SOURCES:
            continue  # a TLS certificate's expiry says nothing about an audit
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
    # Do not credit a supplier with its cloud host's or its own suppliers' certifications.
    excluded_claim = (
        r"(?:hosted\s+(?:on|in|by|with)|runs?\s+on|built\s+on|infrastructure\s+provided\s+by).{0,95}"
        r"\b(?:which|that|who)\s+(?:maintains?|holds?|is|are|has|have)\b.{0,80}(?:soc\s*2|iso|27001|cyber\s+essentials)|"
        r"\b(?:hosting|cloud|infrastructure)\s+providers?\s+(?:are|is|hold|holds|maintain|maintains)\s+"
        r"(?:soc\s*2|iso(?:/iec)?\s*27001)\b"
    )
    pref_url = r"iso[\s-]?27001|iso[\s-]?27701|iso[\s-]?22301|iso[\s-]?42001|cyber[\s-]?essentials|soc[\s-]?2|accreditation|certification|security|trust|esg|sustainability|impact|annual[\s-]report|compliance"
    demote_url = r"\bico\b|ico\.org\.uk|information[\s-]commissioner|cookie|accessibility|gender|privacy[\s-]notice"
    pref_cats = ("Certifications & ISO", "Trust & Security")
    # Never cite an ICO registration page as primary evidence for ISO / SOC 2 certifications
    excl_ico = r"(?:/ico(?:/|$)|ico\.org\.uk|information-commissioner)"

    def cert_hits(pattern: str, tag: str) -> list[EvidenceHit]:
        return _find_hits(
            docs, pattern, tag, own_claims=True, negative_pattern=excluded_claim,
            preferred_url_pattern=pref_url, demoted_url_pattern=demote_url,
            preferred_categories=pref_cats, exclude_url_pattern=excl_ico,
        )

    iso27001 = cert_hits(r"\biso(?:/iec)?\s*27001\b", "ISO 27001")
    iso27701 = cert_hits(r"\biso(?:/iec)?\s*27701\b", "ISO 27701")
    iso22301 = cert_hits(r"\biso\s*22301\b", "ISO 22301")
    iso42001 = cert_hits(r"\biso(?:/iec)?\s*42001\b", "ISO 42001")
    ce_plus = cert_hits(r"\bcyber\s+essentials\s+plus\b", "Cyber Essentials Plus")
    ce_basic = cert_hits(r"\bcyber\s+essentials\b", "Cyber Essentials")
    soc2_t2 = cert_hits(r"\bsoc\s*2\s*type\s*(?:ii|2)\b", "SOC 2 Type II")
    soc2_t1 = cert_hits(r"\bsoc\s*2\s*type\s*(?:i|1)\b", "SOC 2 Type I")
    soc2_gen = cert_hits(r"\bsoc\s*2\b", "SOC 2")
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

    # A proposed audit by itself provides no completed independent assurance.
    if not all_hits or all(h.polarity == "roadmap" for h in all_hits):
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
    has_strong_cert = bool(_affirmed(soc2_t2 + iso27001))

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


# A transfer heading or a cloud platform on its own is not a safeguard or a region.
_TRANSFER_SAFEGUARD = (
    r"\b(?:standard\s+contractual\s+clauses|sccs?|uk\s+(?:international\s+data\s+transfer\s+)?addendum|"
    r"idta|data\s+privacy\s+framework)\b"
)


def eval_c02_data_residency(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"privacy|dpa|data[\s-]protection|data[\s-]processing|security|trust|gdpr"
    demote_url = r"iso[\s-]?9001|iso[\s-]?14001|iso[\s-]?45001|accessibility|gender"
    pref_cats = ("Privacy & DPA", "Trust & Security")
    region = r"(?:united\s+states|european\s+union|europe|eu|eea|us|usa|uk|united\s+kingdom)"
    residency = _find_hits(
        docs,
        rf"\b(?:data\s+residency|region\s+pinning|(?:eu|uk)\s+residency|"
        rf"(?:hosted|stored|data\s+cent(?:re|er)s?)\s+(?:in|within)\s+(?:the\s+)?{region}|"
        rf"(?:stores?|hosts?)\s+(?:\w+\s+){{0,3}}data\s+(?:in|within)\s+"
        rf"(?:(?:\w+\s+){{0,3}}servers?\s+located\s+in\s+)?(?:the\s+)?{region})\b",
        "Data Residency",
        negative_pattern=r"\b(?:not|never|cannot)\s+(?:(?:be|currently)\s+)?(?:store[ds]?|host(?:ed|s)?)\b",
        preferred_url_pattern=pref_url,
        demoted_url_pattern=demote_url,
        preferred_categories=pref_cats,
    )
    transfers = _find_hits(
        docs,
        _TRANSFER_SAFEGUARD,
        "Cross-Border Transfers",
        preferred_url_pattern=pref_url,
        demoted_url_pattern=demote_url,
        preferred_categories=pref_cats,
    )
    if evidence := _supporting_hits(residency, transfers):
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public pages document hosting/data residency and lawful cross-border transfer mechanisms.",
            evidence,
            detected_items=["Hosting/Residency", "Lawful Transfer Safeguards"],
        )
    if residency or transfers:
        if _affirmed(residency) or not transfers:
            found, missing = "hosting/data residency", "lawful transfer safeguards"
        else:
            found, missing = "cross-border transfer mechanisms", "regional data residency options"
        return _make_finding(
            check_cfg,
            "AMBER",
            f"Public pages reference {found}, but {missing} were not fully detailed.",
            residency + transfers,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c03_dpa_gdpr(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    # Strongly prefer Privacy Notice / DPA / GDPR pages; never cite ISO 9001/14001/45001 pages for C03
    pref_url = r"privacy[\s-]notice|privacy[\s-]policy|privacy|dpa|data[\s-]processing|data[\s-]protection|gdpr|legal|terms"
    demote_url = r"iso[\s-]?9001|iso[\s-]?14001|iso[\s-]?45001|iso[\s-]?50001|accessibility|gender|cookie"
    excl_non_privacy = r"iso[\s-]?9001|iso[\s-]?14001|iso[\s-]?45001|iso[\s-]?50001"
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
    uk_gdpr = [h for h in gdpr if re.search(r"\buk\s+gdpr\b", h.snippet, re.IGNORECASE)]
    safeguards = _find_hits(
        docs,
        _TRANSFER_SAFEGUARD,
        "Transfer safeguards",
        preferred_url_pattern=pref_url,
        demoted_url_pattern=demote_url,
        preferred_categories=pref_cats,
        exclude_url_pattern=excl_non_privacy,
    )

    if evidence := _supporting_hits(dpa, gdpr, safeguards):
        parts = ["DPA", "UK GDPR" if _affirmed(uk_gdpr) else "GDPR", "Transfer safeguards"]
        return _make_finding(
            check_cfg,
            "GREEN",
            f"Public legal pages confirm {', '.join(parts)} terms.",
            evidence,
            detected_items=parts,
        )
    if dpa or gdpr:
        what = "a DPA" if dpa else "data protection legislation"
        return _make_finding(
            check_cfg,
            "AMBER",
            f"Public pages reference {what}, but the DPA, GDPR coverage and transfer safeguards were not all confirmed.",
            dpa + gdpr + safeguards,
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
        r"(?:login|sign[\s-]in|authentication|identity|" + _CTX["idp"] + r"|workspace|enterprise|account|mfa|2fa|scim|access\s+control).{0,70}\bsso\b|"
        r"\bsso\b.{0,70}(?:login|sign[\s-]in|authentication|identity|" + _CTX["idp"] + r"|workspace|enterprise|account|mfa|2fa|scim|provisioning)",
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
        r"\b(?:role[\s-]based\s+access\s+controls?|\brbac\b|granular\s+(?:role|permission)s?|scim)\b",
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

    if evidence := _supporting_hits(sso, mfa, rbac):
        return _make_finding(
            check_cfg,
            "GREEN",
            f"Public security pages confirm {', '.join(found_labels)}.",
            evidence,
            detected_items=found_labels,
        )
    if found_labels:
        return _make_finding(
            check_cfg,
            "AMBER",
            f"Public pages mention {', '.join(found_labels)}, but full SSO + MFA + RBAC coverage was not confirmed.",
            hits,
            detected_items=found_labels,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c06_encryption(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"security|trust|dpa|privacy|docs|whitepaper"
    pref_cats = ("Trust & Security", "Privacy & DPA")

    policy_docs = [d for d in docs if d.discovery_source != "tls_probe"]

    def encryption_hits(pattern: str, tag: str) -> list[EvidenceHit]:
        return _find_hits(
            policy_docs, pattern, tag, preferred_url_pattern=pref_url, preferred_categories=pref_cats,
        )

    # Find specifics independently. The first sentence may be generic and an AES
    # cipher in a TLS handshake does not establish how stored data is protected.
    tls = encryption_hits(r"\btls\s*v?1\.[23]\b", "TLS 1.2/1.3")
    storage = r"(?:at[\s-]rest|storage|stored\s+data|databases?)"
    aes = r"aes[\s-]?256"
    gap = r"(?:(?!\btls|\bin[\s-]transit\b).){0,80}"
    strong_rest = encryption_hits(
        rf"\b(?:{storage}{gap}{aes}|{aes}{gap}{storage})\b", "AES-256 at rest",
    )
    # Probe reports include URLs and cipher identifiers which can be dropped
    # by the prose quality filter. They are always transit-only evidence.
    verified = [
        EvidenceHit(d.final_url, clip_snippet(d.extracted_text), "Live TLS Inspection", d.category, 10)
        for d in docs if d.discovery_source == "tls_probe" and re.search(r"\bTLSv1\.[23]\b", d.extracted_text)
    ]
    tls = verified + tls
    if evidence := _supporting_hits(tls, strong_rest):
        items = ["In Transit (TLS 1.2/1.3)", "At Rest (AES-256)"]
        if verified:
            items.append("Live TLS Verified")
        return _make_finding(
            check_cfg, "GREEN",
            "Public evidence confirms TLS 1.2 or 1.3 in transit and AES-256 at rest.",
            evidence, detected_items=items,
        )

    transit = tls or encryption_hits(
        r"\b(?:encrypt(?:ed|ion).{0,35}in[\s-]transit|https\s+in\s+transit|"
        r"in[\s-]transit.{0,35}(?:encrypt|tls|https)|https\b.{0,50}encrypt)", "In Transit",
    )
    rest = strong_rest or encryption_hits(
        r"\b(?:encrypt(?:ed|ion).{0,50}at[\s-]rest|at[\s-]rest.{0,35}encrypt(?:ed|ion)|"
        r"customer[\s-]managed\s+(?:encryption\s+)?keys|cmek)\b", "At Rest",
    )
    if transit or rest:
        labels = []
        if transit:
            labels.append("In Transit (Live TLS Verified)" if verified else "In Transit")
        if rest:
            labels.append("At Rest")
        summary = "Encryption is described, but TLS 1.2/1.3 and AES-256 at rest were not both confirmed."
        if verified and not rest:
            summary = "Live TLS inspection confirms transit protection, but encryption at rest was not explicitly stated."
        return _make_finding(
            check_cfg, "AMBER", summary, transit + rest, detected_items=labels,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c07_bcp_dr_uptime(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"business[\s-]continuity|bcp|disaster|resilience|status|security|trust|esg|iso[\s-]?22301|annual[\s-]report|dpa"
    pref_cats = ("Resilience & Status", "Trust & Security", "Certifications & ISO")
    bcp_dr = _find_hits(
        docs,
        r"\b(?:business\s+continuity|disaster\s+recovery|\bbcp\b|\bdrp\b|\brto\b|\brpo\b|"
        r"recovery\s+time\s+objective|recovery\s+point\s+objective|"
        r"multi[\s-]az|(?:automated|automatic|scheduled|regular|daily|hourly|weekly)\s+"
        r"(?:(?:daily|hourly|weekly|encrypted)\s+)?backups?|backed\s+up\s+(?:daily|hourly|weekly)|point[\s-]in[\s-]time\s+recovery|failover)\b",
        "BCP/DR",
        negative_pattern=r"\b(?:no|without|not\s+(?:perform|take|provide))\s+(?:\w+\s+){0,2}backups?\b",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    uptime_sla = _find_hits(
        docs,
        r"(?:\b99\.\d{1,2}%\s*(?:uptime|availability|sla)|\buptime\s+sla\b|\bservice\s+level\s+agreement\b.{0,80}(?:uptime|availability))",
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
            snippet=clip_snippet(d.extracted_text),
            tag="Status Page",
            category=d.category,
            relevance=18,
        )
        for d in docs
        if d.discovery_source != "statuspage_api"
        and d.category == "Resilience & Status"
        and any(k in d.final_url.lower() for k in ("status.", "/status", "statuspage", "instatus", "betterstack"))
    ]

    if evidence := _supporting_hits(bcp_dr, status_pages + uptime_sla):
        detected = ["BCP/DR"]
        if slas := _affirmed(uptime_sla):
            if status_pages:
                evidence.append(slas[0])
            detected.append("Uptime SLA")
        if status_pages:
            detected.append("Public Status Page")
        return _make_finding(
            check_cfg,
            "GREEN",
            f"Public pages confirm {', '.join(detected)}.",
            evidence,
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
        r"\b(?:bug\s+bounty|" + _CTX["bounty"] + r"|responsible\s+disclosure|"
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

    def policy_hits(pattern: str, tag: str, exclude: str = cookie_neg) -> list[EvidenceHit]:
        return _find_hits(
            docs, pattern, tag, negative_pattern=exclude,
            preferred_url_pattern=pref_url, preferred_categories=pref_cats,
        )

    # A right to request deletion or a retention period alone is not a purge SLA.
    deadline = r"(?:within|after)\s+(?:up\s+to\s+)?\d+\s*(?:days?|months?|years?)\b"
    deletion = r"(?:delet(?:e|ed|ion)|eras(?:e|ed|ure)|purged?|removed?)"
    subject = r"(?:data|information|content|accounts?|workspaces?|pages?|files?|backups?)"
    # Initiating a process within a window is weaker than finishing it.
    start = r"(?:start(?:s|ed)?|begins?|begun|initiat(?:e[sd]?|ion)|commence[sd]?)"
    process = r"(?:deletion|erasure|deleting|erasing|purging|removal)"
    start_only = rf"\b(?:{start}\s+(?:the\s+)?{process}|{process}\s+(?:process\s+)?(?:will\s+|is\s+)?{start})\b"
    timed = policy_hits(
        rf"\b(?:{subject}\b.{{0,80}}\b{deletion}\b.{{0,55}}|"
        rf"{deletion}\b.{{0,45}}\b{subject}\b.{{0,55}}){deadline}",
        "Deletion deadline",
        exclude=rf"{cookie_neg}|{start_only}" + r"|\b(?:deletion|erasure)\s+requests?\b|\b(?:not|never)\s+(?:be\s+)?"
        r"(?:delet(?:e|ed)|eras(?:e|ed)|remov(?:e|ed)|purged?)\b",
    )
    general = policy_hits(
        rf"{start_only}.{{0,65}}\b{subject}\b|\b{subject}\b.{{0,65}}{start_only}|"
        r"\b(?:delete\s+your\s+(?:account|data|content|workspace)|right\s+to\s+(?:erasure|deletion)|"
        r"request\s+(?:that\s+\w+\s+)?(?:delet(?:e|ion)|eras(?:e|ure))\b.{0,45}\b(?:data|information)|"
        r"(?:return\s+or\s+)?delet(?:e|ion\s+of)\s+(?:customer|personal)\s+data|"
        r"(?:customi[sz]e|configure|set)\s+(?:\w+\s+){0,3}retention\s+(?:settings|periods?|polic(?:y|ies))|"
        r"retain(?:ed|s|ing)?\b.{0,55}\b(?:data|information|content)\b.{0,30}\bfor\s+"
        r"(?:up\s+to\s+)?\d+\s*(?:days?|months?|years?))\b",
        "Deletion rights or retention policy",
    )

    if deadlines := _affirmed(timed):
        return _make_finding(
            check_cfg, "GREEN", "Public policy specifies a data deletion timeframe.",
            deadlines + _affirmed(general),
        )
    if general or timed:
        return _make_finding(
            check_cfg, "AMBER",
            "Retention controls or deletion rights are described, but a deletion deadline was not confirmed.",
            general + timed,
        )
    return _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])


def eval_c11_subprocessors(check_cfg: dict[str, Any], docs: list[FetchedDocument]) -> CheckFinding:
    pref_url = r"sub[\s-]?processor|dpa|privacy|trust|legal"
    pref_cats = ("Subprocessors", "Privacy & DPA")
    subproc_list = _find_hits(
        docs,
        r"\b(?:sub[\s-]?processors?)\b.{0,120}(?:list|" + _CTX["infra"] + r"|below|following)|"
        r"(?:list\s+of|current|following|only)\s+sub[\s-]?processors?\b|"
        r"\bour\s+sub[\s-]?processors?\s+(?:include|are\s+listed)\b|"
        r"\bsub[\s-]?processors?\s+(?:that\s+)?we\s+use\b",
        "Subprocessor Register",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    # A table heading can be on a separate line from its rows. Require a
    # named provider on that same register before treating it as a list.
    named_sp = extract_named_subprocessors(docs)
    register_urls = {item["source_url"] for item in named_sp["all"]}
    subproc_list += _find_hits(
        [d for d in docs if d.final_url in register_urls],
        r"\bsub[\s-]?processor\s*\((?:legal\s+entity|name|company)\)", "Subprocessor table",
    )
    change_notice = _find_hits(
        docs,
        r"(?:sub[\s-]?processors?).{0,160}(?:days?\s+(?:prior\s+|advance\s+)?notice|subscribe|notification|notify|object(?:ion)?)|"
        r"(?:advance\s+notice|prior\s+(?:written\s+)?notice|subscribe\s+to\s+updates|right\s+to\s+object).{0,140}sub[\s-]?processors?",
        "Change Notice / Objection",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    # A dedicated register can put its notice commitment on a separate line.
    lists = {h.url for h in _affirmed(subproc_list)}
    change_notice += _find_hits(
        [d for d in docs if d.category == "Subprocessors" and d.final_url in lists],
        r"\b(?:advance|prior)\s+(?:written\s+)?notice\s+(?:of|for)\s+"
        r"(?:(?:material|significant|any|all|such)\s+)?changes\b",
        "Advance notice on register",
    )
    named_names = [x["name"] for x in named_sp.get("all", [])]
    named_note = (
        f" Named subprocessors identified ({len(named_names)}): {', '.join(named_names[:6])}"
        + ("…" if len(named_names) > 6 else ".")
        if named_names
        else ""
    )
    if evidence := _supporting_hits(subproc_list, change_notice):
        return _make_finding(
            check_cfg,
            "GREEN",
            "Public subprocessor register and advance change-notification / objection process are documented." + named_note,
            evidence,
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
        r"\byou\s+(?:may|shall|must|will|agree)\s+not\s+use\b|\bcompeting\s+(?:ai\s+)?model\b|"
        r"\b(?:choose|look\s+for|select|ask)\s+(?:a\s+|an\s+|your\s+)?(?:vendors?|providers?|tools?)\s+that\b|\bwhether\b.{0,60}\btrain"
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
        r"(?:opt(?:ed)?[\s-]?out\s+of\s+(?:(?:model|data|ai)\s+)?training|model\s+training\s+opt[\s-]?out|"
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
    zdr = r"(?:zero[\s-](?:data|day)[\s-]retention|zdr|zero\s+retention\s+(?:agreement|policy|mode|option))"
    # A conditional agreement with a processor is weaker than an option
    # offered to the customer. A bare acronym or a question proves neither.
    limitation = (
        r"\b(?:(?:where|when|if)\b.{0,70}(?:supported|available|possible)|"
        r"(?:subject\s+to|depend(?:s|ing)\s+on)\s+(?:the\s+)?(?:provider|subprocessor)|"
        r"(?:provider|model)[\s-]specific)\b"
    )
    unavailable = r"\b(?:unavailable|not\s+(?:currently\s+)?(?:available|supported|offered|offer|support|provide))\b"
    zdr_yes = _find_hits(
        docs,
        rf"\b(?:{zdr}.{{0,45}}\b(?:available|enabled|supported|offered|applies)|"
        rf"(?:offers?|provides?|supports?|enables?)\s+(?:a\s+)?{zdr}|"
        r"(?:do\s+not|does\s+not|never)\s+(?:store|retain|log)\s+(?:your\s+)?(?:prompts?|inputs?|outputs?|code|api\s+(?:requests?|data)))\b",
        "ZDR Confirmed",
        negative_pattern=rf"{limitation}|{unavailable}|\?",
        preferred_url_pattern=pref_url,
        preferred_categories=pref_cats,
    )
    conditional = _find_hits(
        docs,
        rf"\b(?:{zdr}.{{0,110}}{limitation}|{limitation}.{{0,110}}{zdr}|"
        rf"(?:implemented|enabled|use[sd]?)\s+\S+['’]s\s+{zdr})\b",
        "Provider-dependent ZDR",
        negative_pattern=unavailable,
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
    if conditional:
        return _make_finding(
            check_cfg, "AMBER",
            "ZDR is conditional or provider-specific. Confirm coverage for the requested service and model.",
            conditional,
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
    aup_neg = r"\byou\s+(?:may|shall|must|agree)\s+not\b|\bnot\s+attempt\s+to\b|\bacceptable\s+use\b|\b(?:cannot|fail\s+to|not)\s+(?:identify|detect)\b"
    pi_defence = _find_hits(
        docs,
        r"(?:identif(?:y|ies|ying)|detect(?:s|ing)?|protect(?:s|ing|ion)?|defend(?:s|ing)?|mitigat(?:e|es|ing|ion)|guard(?:rail)?s?|prevent(?:s|ing)?|isolat(?:e|es|ing|ion))"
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
        r"\baudit\s+(?:logs?|logging)\b.{0,120}\b(?:siem|" + _CTX["siem"] + r"|exports?|exportable|exported|streams?|streaming|streamed)\b|"
        r"\b(?:siem|" + _CTX["siem"] + r"|export(?:able|ed)?|stream(?:ed|ing)?)\b.{0,100}\baudit\s+logs?\b",
        "Audit Logs + Export/SIEM",
        negative_pattern=r"\b(?:cannot|can't|not|no|without)\s+(?:be\s+)?(?:export|stream|siem)",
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
        r"(?:ai\s+(?:features?|models?|sub[\s-]?processors?|providers?|inference)|llm|large\s+language\s+model|powered\s+by|zero[\s-]data[\s-]retention).{0,140}"
        r"\b(?:" + _CTX["ai"] + r")\b|"
        r"\b(?:" + _CTX["ai"] + r")\b.{0,100}\b(?:model\s+provider|llm\s+provider|ai\s+sub[\s-]?processor|zero[\s-]data[\s-]retention)\b|"
        r"(?-i:\b(?:model|LLM|AI)\s+providers?\s*(?:,\s*(?:such\s+as|including|like)\s+|:\s*|\())[A-Z][a-zA-Z]+"
        r"|" r"(?-i:\b(?:models?|LLMs?|large\s+language\s+models?)\s+(?:provided|offered|hosted|supplied)\s+by\s+[A-Z][a-zA-Z]+)",
        "Named AI/LLM Providers",
    )
    first_party = _find_hits(
        docs,
        r"(?:first[\s-]party\s+(?:models?|hosting)|we\s+(?:build|train|develop|run|host|operate)(?:\s+and\s+(?:host|run|operate|serve))?\s+our\s+own\s+(?:ai\s+|language\s+)?models?)",
        "First-Party Model Hosting",
    )
    generic_third_party = _find_hits(
        docs,
        r"\b(?:third[\s-]party\s+(?:ai(?:\s+model)?|llm|model)\s+(?:providers?|services?|sub[\s-]?processors?)|"
        r"(?:our|several|multiple|external)\s+(?:ai|llm)\s+sub[\s-]?processors?)\b",
        "Generic Third-Party AI Providers",
    )

    named_sp = extract_named_subprocessors(docs)
    ai_sp = named_sp.get("ai", [])
    # Catalogue names are normalised labels. Cite the actual register text,
    # including provider rows that are too short for the sentence filter.
    ai_table_hits = []
    if ai_sp:
        pages = {d.final_url: d.extracted_text for d in docs}
        patterns = {name: pattern for name, category, pattern in SUBPROCESSOR_CATALOGUE if category == "ai"}
        for item in ai_sp:
            url = item["source_url"]
            text = pages[url]
            match = re.search(patterns.get(item["name"]) or re.escape(item["name"]), text, re.IGNORECASE)
            if match:
                start = max(text.rfind("\n", 0, match.start()) + 1, match.start() - 70)
                ai_table_hits.append(EvidenceHit(
                    url, clip_snippet(text[start:start + 230]), "Named AI Subprocessor", "Subprocessors", 22,
                ))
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


_ASSURANCE_IDS = {
    "C19": "cyber_insurance", "C20": "dlp_controls",
    "C21": "pen_test", "C22": "incident_response",
}


def assurance_rubric(rubric: dict[str, Any]) -> dict[str, Any]:
    """Return the extended rubric for both evaluation and follow-up generation."""
    existing = {c["id"] for c in rubric["checks"]}
    extra = [c for c in rubric.get("assurance_checks", []) if c["id"] not in existing]
    return {**rubric, "checks": rubric["checks"] + extra}


def _grade_assurance(r: dict[str, Any], body: str = "") -> tuple[str, list[str]]:
    """Grade one inventory row. Green needs the stated specifics."""
    text = " ".join([r["title"], r["summary"], body[:20000]])
    held = r["status"] == A.PUBLIC and r["provenance"] in ("Public PDF", "Public web page")

    def has(pattern):
        return bool(re.search(pattern, text, re.I))

    details = [v for v in (r["issuer"], r["issued"], r["expires"]) if v]
    kind = r["type"]
    if kind == "cyber_insurance":
        amount = re.search(r"(?:[£€$]|\b(?:GBP|USD|EUR) )\s*\d[\d,.]*(?: ?(?:million|m|k)\b)?", text, re.I)
        if amount:
            details.append(amount[0].rstrip("."))
        complete = held and r["issuer"] and amount and r["freshness"] == "current"
    elif kind == "pen_test":
        independent = has(r"\b(?:independent|external|third[ -]party|crest)\b")
        scope = r["scope"] or has(r"\bscope[: ]+\w+|\b(?:web application|api|infrastructure|network|mobile app)\b")
        if independent:
            details.append("CREST mentioned" if has(r"\bcrest\b") else "Independent tester")
        complete = held and independent and scope and r["issued"] and r["freshness"] == "current"
    elif kind == "dlp_controls":
        channels = [name for name, pattern in (("Endpoint", r"\bendpoints?\b"), ("Email", r"\be-?mails?\b"),
                    ("SaaS", r"\bsaas\b")) if has(pattern)]
        blocking = has(r"\bblock(?:s|ing|ed)?\b") and not has(r"\b(?:monitor(?:ing)?[ -]only|no blocking|non-blocking)\b")
        details = channels + (["Blocking"] if blocking else [])
        if has(r"\bmonitor(?:ing|s|ed)?\b"):
            details.append("Monitoring")
        complete = blocking and len(channels) >= 2
    else:
        plan = has(r"\b(?:incident[ -]response|ir) (?:plan|policy|playbook)\b")
        tested = has(r"\b(?:table[ -]?top|drills?|exercises?|tested|testing|rehears\w+|simulations?)\b")
        notice = has(r"\b(?:(?:breach|incident) notifications?|notif(?:y|ies|ied|ication to) (?:affected )?(?:customers|clients))\b")
        details = [label for label, present in (("Plan", plan), ("Exercises", tested), ("Notification", notice)) if present]
        complete = plan and tested and notice
    if kind in ("cyber_insurance", "pen_test") and r["freshness"] == "expired":
        return "RED", details
    return ("GREEN" if complete else "AMBER"), details


def _evidence_rows(profile, *kinds):
    return [r for r in profile[0] if r["type"] in kinds and r["status"] in (A.PUBLIC, A.GATED, A.CLAIM)]


def _row_hit(r, relevance=20):
    snippet = r["summary"] or r["title"] or r["label"]
    if r["status"] == A.GATED and r["title"]:
        snippet = f"{r['title']} (available on request)" + (f": {r['summary']}" if r["summary"] and r["title"] not in r["summary"] else "")
    elif r["status"] == A.PUBLIC:
        facts = ", ".join(f"{k} {r[k]}" for k in ("issuer", "identifier", "issued", "expires") if r[k])
        snippet = r["title"] + (f" ({facts})" if facts else "")
    return EvidenceHit(r["url"], clip_snippet(snippet), r["label"], "Trust & Security", relevance)


def _row_provenance(r) -> str:
    if r["status"] == A.PUBLIC and r["provenance"] == "Public PDF" and r["type"] in A.CERTS and (r["issuer"] or r["identifier"] or r["expires"]):
        return "Verified Primary"
    return "Stated Policy" if r["provenance"] in ("Public PDF", "Public web page") else "Self-Claimed"


def _evaluate_assurance(cfg, profile, bodies):
    kind = _ASSURANCE_IDS[cfg["id"]]
    best = None
    for r in _evidence_rows(profile, kind):
        body = bodies.get(r["url"], "") if r["status"] == A.PUBLIC else ""
        grade, details = _grade_assurance(r, body)
        priority = (grade == "GREEN", grade == "AMBER", len(details), A.RANK[r["status"]])
        if best is None or priority > best[0]:
            best = priority, r, grade, details
    if not best:
        denial = next((d for d in profile[1].get("denials", []) if d["type"] == kind), None)
        if denial:
            f = _make_finding(cfg, "RED", cfg["criteria"]["RED"], [EvidenceHit(denial["url"], clip_snippet(denial["summary"]), kind, "")])
            f.provenance = "Stated Policy"
            return f
        if profile[1].get("status") == A.UNREAD:
            return _ask_vendor(cfg, f"Unknown: the trust centre at {profile[1]['url']} could not be read. " + cfg["criteria"]["ASK_VENDOR"])
        return _ask_vendor(cfg, cfg["criteria"]["ASK_VENDOR"])
    _, r, grade, details = best
    summary = cfg["criteria"][grade]
    if r["status"] == A.GATED:
        summary = f"'{r['title']}' is available on request. " + summary
    finding = _make_finding(cfg, grade, summary, [_row_hit(r)], detected_items=details)
    finding.provenance = _row_provenance(r)
    return finding


def _align_with_rows(cid, finding, rows):
    """Word a check so it does not present a mere reference as a document the inventory lacks."""
    public = [r for r in rows if r["status"] == A.PUBLIC]
    if public:
        return
    state = "offered on request" if any(r["status"] == A.GATED for r in rows) else "claimed by the supplier" if rows else ""
    s, items = finding.summary, list(finding.detected_items)
    if cid == "C03":
        if "DPA" in items:
            items[items.index("DPA")] = "DPA referenced"
            rest = ", ".join(i for i in items if i != "DPA referenced")
            s = f"Public pages refer to a DPA and mention {rest}, but no public DPA document was found" + (f" ({state})." if state else ".")
        else:
            s = s.replace("Public pages reference a DPA,", "Public pages refer to a DPA (no public DPA document found),")
    elif cid == "C07":
        label = f"BCP/DR {state}" if state else "backup or recovery measures"
        items = [label if i in ("BCP/DR", "BCP/DR disclosures") else i for i in items]
        s = s.replace("Public pages confirm BCP/DR", f"Public pages describe {label}").replace("BCP/DR disclosures", label)
    elif cid == "C08" and finding.status == "GREEN":
        what = ", ".join(items)
        items = [f"{i} (referenced)" for i in items]
        s = f"Public pages refer to a disclosure programme ({what}), but no public policy document was found."
    elif cid == "C11":
        named = [i for i in items if i not in ("Public Register", "Change Notice")]
        if not named:
            # No list was found and no subprocessor was identified: this is a reference only.
            items = ["Subprocessor list referenced" if i == "Public Register" else i for i in items]
            s = s.replace("Public subprocessor register and advance change-notification / objection process are documented.",
                          "Public pages refer to a subprocessor list and describe change notice, but the list itself was not found.")
            s = s.replace("Public pages evidence a public subprocessor list,", "Public pages refer to a subprocessor list (the list itself was not found),")
    finding.summary, finding.detected_items = s, items


def _c01_kind(item: str) -> str:
    low = item.lower()
    if low.startswith("penetration"):
        return "pen_test"
    if low.startswith("self-claimed"):
        return ""
    ks = A.kinds_in(item)
    return ks[0] if ks else ""


_C01_NAMES = {"iso27001": "ISO/IEC 27001", "iso27701": "ISO/IEC 27701", "iso42001": "ISO/IEC 42001", "pen_test": "Penetration Testing"}
_C01_ORDER = ["soc2", "iso27001", "iso27701", "iso22301", "iso42001", "cyber_essentials"]
_TYPE2 = re.compile(r"types?\s*-?\s*(?:(?:i|1)\s*(?:&|and|/|,|\+)\s*(?:type\s*)?)?(?:ii|2)\b|type2", re.I)
_TYPE1 = re.compile(r"type\s*-?\s*(?:i|1)\b|type1", re.I)


def _held(r) -> bool:
    """A document that was actually opened and read, or an entry in an independent registry."""
    return r["status"] == A.PUBLIC and r["provenance"] in ("Public PDF", "Public web page", "Registry")


def _c01_label(r, bodies, earlier) -> str:
    kind = r["type"]
    text = f"{r['title']} {r['summary']} {r.get('period') or ''}"
    if _held(r):
        text += " " + bodies.get(r["url"], "")[:20000]
    if kind == "soc2":
        if _TYPE2.search(text):
            return "SOC 2 Type II"
        if _TYPE1.search(text):
            return "SOC 2 Type I"
        # Keep the more specific wording the evaluator read, unless this is the document itself.
        if not _held(r):
            for name in ("SOC 2 Type II", "SOC 2 Type I"):
                if name in earlier:
                    return name
        return "SOC 2 (type unspecified)"
    if kind == "cyber_essentials" and (re.search(r"essentials\s*plus", text, re.I) or (not _held(r) and "Cyber Essentials Plus" in earlier)):
        return "Cyber Essentials Plus"
    return _C01_NAMES.get(kind, r["label"])


def _c01_from_rows(cfg, finding: CheckFinding, profile, bodies) -> CheckFinding:
    """Grade C01 from the inventory alone: Green needs a current public ISO 27001 or SOC 2 Type II document."""
    rows = [r for r in _evidence_rows(profile, *sorted(A.CERTS), "pen_test") if r["url"]]
    guard = finding.summary.startswith(("[Roadmap guard]", "[Negation guard]"))
    if not rows:
        return finding if guard or finding.status not in ("GREEN", "AMBER") else _ask_vendor(cfg, cfg["criteria"]["ASK_VENDOR"])
    if guard and all(r["type"] == "pen_test" for r in rows):
        return finding
    earlier = finding.detected_items if finding.status in ("GREEN", "AMBER") and not guard else []

    def order(r):
        k = r["type"]
        return (r["freshness"] == "expired" and _held(r), not _held(r), -A.RANK[r["status"]], _C01_ORDER.index(k) if k in _C01_ORDER else 20 if k == "pen_test" else 10, k)

    groups = {"held": [], "listed": [], "gated": [], "claimed": [], "expired": []}
    seen, lead, strong = set(), [], False
    for r in sorted(rows, key=order):
        label = _c01_label(r, bodies, earlier)
        if r["type"] in seen:
            continue
        seen.add(r["type"])
        if _held(r) and r["freshness"] == "expired":
            g = "expired"
        elif _held(r):
            g = "held"
            strong = strong or label in ("ISO/IEC 27001", "SOC 2 Type II")
        else:
            g = {A.PUBLIC: "listed", A.GATED: "gated"}.get(r["status"], "claimed")
        groups[g].append(label)
        if g == "held" and label in ("ISO/IEC 27001", "SOC 2 Type II"):
            lead.insert(0, r)
        else:
            lead.append(r)
    say = lambda g: ", ".join(groups[g][:6])
    parts = []
    if groups["held"]:
        parts.append(("Public certificate or report found for " if strong else "Public document found for ") + say("held") + ".")
    if groups["expired"]:
        parts.append(f"Expired document: {say('expired')}.")
    if groups["listed"]:
        parts.append(f"Listed publicly but not opened: {say('listed')}.")
    if groups["gated"]:
        parts.append(f"Offered on request: {say('gated')}.")
    if groups["claimed"]:
        parts.append(f"Self-claimed only, no document found: {say('claimed')}.")
    if not strong:
        pending = [x for g in ("gated", "claimed", "expired") for x in groups[g]]
        if groups["listed"]:
            parts.append(f"Open and check {', '.join(groups['listed'][:3])}.")
        if pending or not groups["listed"]:
            want = ", ".join(pending[:4]) + (" and the rest" if len(pending) > 4 else "") if pending else "ISO 27001 or SOC 2 Type II"
            parts.append(f"Request the current certificate or report for {want}, with scope and dates.")
    items = [x for g, xs in groups.items() for x in xs if g != "expired"] + [f"{x} (expired)" for x in groups["expired"]]
    if not strong and (groups["claimed"] or groups["gated"]):
        items.append("Self-claimed (unverified)")
    out = _make_finding(cfg, "GREEN" if strong else "AMBER", " ".join(parts),
                        [_row_hit(r, 40 - i) for i, r in enumerate(lead[:3])], detected_items=items)
    out.provenance = _row_provenance(lead[0]) if strong else "Self-Claimed"
    return out


def _reconcile(cfg, finding: CheckFinding, profile, bodies=None) -> CheckFinding:
    """Keep a check consistent with the inventory rows for the same topic."""
    cid = cfg["id"]
    if cid == "C01":
        return _c01_from_rows(cfg, finding, profile, bodies or {})
    kinds = {"C03": ("dpa",), "C07": ("bcp_dr",), "C08": ("vuln_disclosure",), "C11": ("subprocessors",)}.get(cid)
    if kinds and finding.status in ("GREEN", "AMBER") and not finding.summary.startswith("["):
        _align_with_rows(cid, finding, _evidence_rows(profile, *kinds))
    if kinds and finding.status == "ASK_VENDOR":
        rows = [r for r in _evidence_rows(profile, *kinds) if r["status"] != A.CLAIM]
        if rows:
            out = _make_finding(cfg, "AMBER", f"{rows[0]['label']} found ({rows[0]['status'].lower()}), but the full detail this check needs was not confirmed.",
                                [_row_hit(rows[0])], detected_items=[rows[0]["label"]])
            out.provenance = _row_provenance(rows[0])
            return out
    return finding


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
    # Provenance follows the source of the quoted evidence. A technical probe cited alongside
    # does not turn a sentence on a web page into a verified observation.
    needle = re.split(r" \| |…", finding.evidence_snippet)[0].strip()[:50].lower()
    quoted = [d for d in source_docs if needle and needle in " ".join(d.extracted_text.lower().split())]
    if any(d.discovery_source in PRIMARY_DISCOVERY_SOURCES for d in quoted):
        return "Verified Primary"
    d = quoted[0] if quoted else source_docs[0]
    if not quoted and all(x.discovery_source in PRIMARY_DISCOVERY_SOURCES for x in source_docs):
        return "Verified Primary"
    if d.is_pdf and finding.check_id == "C01" and d.pdf_metadata.get("certificate_facts"):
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
    profile: tuple[list[dict], dict] | None = None,
) -> list[CheckFinding]:
    """Evaluate the configured rubric checks strictly from live-fetched HTTP 200 public documents."""
    if profile is None:
        home = next((d.final_url for d in documents if d.discovery_source == "homepage"), "")
        profile = A.extract_assurance_profile(documents, vendor_url=home)
    usable = _usable_docs(A.mark_documents(documents, profile))
    bodies = {d.final_url: d.extracted_text for d in usable}
    freshness_by_url = {f['url']: f for f in extract_policy_freshness(usable)}
    findings: list[CheckFinding] = []

    for check_cfg in rubric["checks"]:
        cid = check_cfg["id"]
        if bool(check_cfg.get("ai_only", False)) and not ai_applicable:
            findings.append(_na_finding(check_cfg))
            continue

        if cid in _ASSURANCE_IDS:
            findings.append(_evaluate_assurance(check_cfg, profile, bodies))
            continue

        fn = EVALUATOR_DISPATCH.get(cid)
        if fn is None:
            findings.append(_ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"]))
            continue

        finding = fn(check_cfg, usable)

        if finding.status in ("GREEN", "AMBER", "RED"):
            usable_by_url = {}
            for d in usable:
                usable_by_url.setdefault(d.final_url, []).append(d)
            verified_urls = [u for u in finding.source_urls if u in usable_by_url]
            if not verified_urls or not finding.evidence_snippet.strip():
                finding = _ask_vendor(check_cfg, check_cfg["criteria"]["ASK_VENDOR"])
            else:
                finding.source_urls = verified_urls
                finding.provenance = _infer_provenance(finding, [d for u in verified_urls for d in usable_by_url[u]])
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

        findings.append(_reconcile(check_cfg, finding, profile, bodies))

    return findings
