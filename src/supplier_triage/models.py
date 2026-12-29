"""Core data models for the AI & SaaS Supplier Risk Triage Kit."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


VALID_STATUSES = ("GREEN", "AMBER", "RED", "ASK_VENDOR", "N/A")

DOCUMENT_CATEGORIES = (
    "Certifications & ISO",
    "Trust & Security",
    "Privacy & DPA",
    "Subprocessors",
    "Resilience & Status",
    "Vulnerability & Advisories",
    "AI Governance",
)


@dataclass
class TriageRequest:
    vendor_name: str
    vendor_url: str
    use_case: str = "General business evaluation"
    sensitive_data: bool = False
    autonomous_writes: bool = False
    ai_applicable: bool = True
    extra_urls: list[str] = field(default_factory=list)
    nvd_query: str | None = None
    nvd_product_tokens: list[str] = field(default_factory=list)


@dataclass
class FetchedDocument:
    requested_url: str
    final_url: str
    http_status: int | None
    outcome: str  # ok | blocked | js_shell | http_error | timeout | error
    category: str
    content_type: str = ""
    title: str = ""
    extracted_text: str = ""
    char_count: int = 0
    note: str = ""
    fetched_at_london: str = ""
    is_pdf: bool = False
    pdf_metadata: dict[str, Any] = field(default_factory=dict)
    platform_tag: str = ""  # e.g. "Vanta Trust Centre", "Drata Trust Centre", "Instatus"
    discovery_source: str = ""  # e.g. "homepage", "nav/footer", "sitemap", "hub_link", "pdf_link"
    raw_bytes: bytes | None = field(default=None, repr=False)
    discovered_links: list[tuple[str, str, bool]] = field(default_factory=list, repr=False)
    link_title: str = ""  # text of the link that led here
    catalogue: dict[str, Any] = field(default_factory=dict, repr=False)
    table_rows: list[list[str]] = field(default_factory=list, repr=False)
    unread_reason: str = ""
    terms_url: str = ""
    rendered: bool = False

    @property
    def usable_for_evidence(self) -> bool:
        return (
            self.outcome == "ok"
            and self.http_status == 200
            and (bool(self.extracted_text.strip()) or self.is_pdf)
        )

    def to_public_dict(self, include_preview: bool = True) -> dict[str, Any]:
        preview = ""
        if include_preview and self.extracted_text:
            clean = " ".join(self.extracted_text.split())
            preview = clean[:420] + ("..." if len(clean) > 420 else "")
        return {
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "http_status": self.http_status,
            "outcome": self.outcome,
            "category": self.category,
            "content_type": self.content_type,
            "title": self.title,
            "char_count": self.char_count,
            "note": self.note,
            "fetched_at_london": self.fetched_at_london,
            "is_pdf": self.is_pdf,
            "pdf_metadata": self.pdf_metadata,
            "platform_tag": self.platform_tag,
            "discovery_source": self.discovery_source,
            "preview": preview,
            "link_title": self.link_title,
            "rendered": self.rendered,
        }


@dataclass
class TierDecision:
    tier_id: str
    level: int
    label: str
    summary: str
    review_action: str
    rationale: str
    auto_escalated: bool = False
    escalation_reasons: list[str] = field(default_factory=list)
    escalation_source_urls: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CheckFinding:
    check_id: str
    number: int
    group: str
    name: str
    ai_only: bool
    status: str  # GREEN | AMBER | RED | ASK_VENDOR | N/A
    summary: str
    evidence_snippet: str = ""
    source_urls: list[str] = field(default_factory=list)
    detected_items: list[str] = field(default_factory=list)
    provenance: str = ""  # Verified Primary | Stated Policy | Self-Claimed | Ask Vendor | N/A
    freshness_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FollowUpQuestion:
    check_id: str
    check_name: str
    status: str
    priority_score: int
    question: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TriageResult:
    vendor_name: str
    vendor_slug: str
    vendor_url: str
    use_case: str
    sensitive_data: bool
    autonomous_writes: bool
    ai_applicable: bool
    generated_at_london: str
    rubric_version: str
    tier: TierDecision
    findings: list[CheckFinding]
    follow_up_questions: list[FollowUpQuestion]
    documents: list[FetchedDocument]
    elapsed_seconds: float = 0.0
    tls_posture: dict[str, Any] = field(default_factory=dict)
    uk_ico_registrations: list[dict[str, Any]] = field(default_factory=list)
    dns_posture: dict[str, Any] = field(default_factory=dict)
    discovered_subdomains: list[str] = field(default_factory=list)
    subdomain_source: str = ""
    statuspage_info: dict[str, Any] = field(default_factory=dict)
    companies_house_entities: list[dict[str, Any]] = field(default_factory=list)
    named_subprocessors: dict[str, Any] = field(default_factory=dict)
    policy_freshness: list[dict[str, Any]] = field(default_factory=list)
    bug_bounty_links: list[dict[str, str]] = field(default_factory=list)
    # Class defaults keep older cached reports readable after an upgrade.
    breach_history: dict[str, Any] | None = None
    snapshot_diff: dict[str, Any] | None = None
    assurance_documents: list[dict[str, Any]] = field(default_factory=list)
    trust_centre: dict[str, Any] = field(default_factory=dict)
    intelligence: dict[str, Any] = field(default_factory=dict)
    lookup_status: dict[str, dict[str, str]] = field(default_factory=dict)

    def status_counts(self) -> dict[str, int]:
        counts = {s: 0 for s in VALID_STATUSES}
        for f in self.findings:
            counts[f.status] = counts.get(f.status, 0) + 1
        return counts

    def fetch_counts(self) -> dict[str, int]:
        counts = {
            "total": len(self.documents),
            "ok": 0,
            "blocked": 0,
            "js_shell": 0,
            "http_error": 0,
            "other_error": 0,
            "pdf": 0,
        }
        for d in self.documents:
            if d.outcome == "ok":
                counts["ok"] += 1
                if d.is_pdf:
                    counts["pdf"] += 1
            elif d.outcome == "blocked":
                counts["blocked"] += 1
            elif d.outcome == "js_shell":
                counts["js_shell"] += 1
            elif d.outcome == "http_error":
                counts["http_error"] += 1
            else:
                counts["other_error"] += 1
        return counts

    def detected_platforms(self) -> list[dict[str, str]]:
        seen: set[tuple[str, str]] = set()
        out: list[dict[str, str]] = []
        for d in self.documents:
            if d.platform_tag:
                url = d.final_url or d.requested_url
                key = (d.platform_tag, url)
                if key not in seen:
                    seen.add(key)
                    out.append({"platform": d.platform_tag, "url": url, "outcome": d.outcome})
        return out

    def to_dict(self, include_preview: bool = True) -> dict[str, Any]:
        return {
            "vendor_name": self.vendor_name,
            "vendor_slug": self.vendor_slug,
            "vendor_url": self.vendor_url,
            "use_case": self.use_case,
            "sensitive_data": self.sensitive_data,
            "autonomous_writes": self.autonomous_writes,
            "ai_applicable": self.ai_applicable,
            "generated_at_london": self.generated_at_london,
            "rubric_version": self.rubric_version,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
            "tls_posture": self.tls_posture,
            "dns_posture": self.dns_posture,
            "discovered_subdomains": self.discovered_subdomains,
            "subdomain_source": self.subdomain_source,
            **({"lookup_status": self.lookup_status} if self.lookup_status else {}),
            "statuspage_info": self.statuspage_info,
            "companies_house_entities": self.companies_house_entities,
            "named_subprocessors": self.named_subprocessors,
            "policy_freshness": self.policy_freshness,
            "bug_bounty_links": self.bug_bounty_links,
            **({"breach_history": self.breach_history} if self.breach_history else {}),
            **({"snapshot_diff": self.snapshot_diff} if self.snapshot_diff else {}),
            "detected_platforms": self.detected_platforms(),
            "uk_ico_registrations": self.uk_ico_registrations,
            "tier": self.tier.to_dict(),
            "status_counts": self.status_counts(),
            "fetch_counts": self.fetch_counts(),
            "assurance_documents": self.assurance_documents,
            "trust_centre": self.trust_centre,
            "intelligence": self.intelligence,
            "findings": [f.to_dict() for f in self.findings],
            "follow_up_questions": [q.to_dict() for q in self.follow_up_questions],
            "documents": [d.to_public_dict(include_preview=include_preview) for d in self.documents],
        }
