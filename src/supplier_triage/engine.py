"""High-level orchestration engine tying collection, tiering, evaluation, and reporting together."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any

from .breaches import BreachCatalogue
from .collector import (
    collect_vendor_evidence,
    extract_uk_ico_registrations,
    normalise_vendor_input,
    now_london_str,
    slugify,
)
from .discovery import (
    extract_bug_bounty_links,
    extract_named_subprocessors,
    extract_policy_freshness,
)
from .assurance import extract_assurance_profile
from .evaluator import assurance_rubric, detect_data_sensitivity_signals, evaluate_all_checks
from .intelligence import collect_intelligence
from .models import FetchedDocument, TriageRequest, TriageResult
from .monitoring import compare_snapshot
from .questions import generate_follow_up_questions
from .rubric import compute_tier, load_rubric


def run_triage(
    vendor: str,
    *,
    vendor_name: str | None = None,
    use_case: str = "General business evaluation",
    sensitive_data: bool = False,
    autonomous_writes: bool = False,
    ai_applicable: bool = True,
    extra_urls: list[str] | None = None,
    nvd_query: str | None = None,
    nvd_product_tokens: list[str] | None = None,
    rubric_path: Path | str | None = None,
    max_pages: int = 24,
    timeout: float = 6.0,
    time_budget: float = 20.0,
    include_nvd: bool = True,
    include_tls: bool = True,
    include_deep: bool = True,
    breach_catalogue: BreachCatalogue | None = None,
    previous_dir: Path | None = None,
    include_intelligence: bool = True,
    include_assurance_checks: bool = True,
    prefetched_documents: list[FetchedDocument] | None = None,
    prefetched_tls_posture: dict[str, Any] | None = None,
    prefetched_intelligence: dict[str, Any] | None = None,
) -> TriageResult:
    """Execute end-to-end public-evidence supplier risk triage."""
    started = time.monotonic()
    inferred_name, homepage_url = normalise_vendor_input(vendor)
    display_name = (vendor_name or inferred_name).strip()
    rubric: dict[str, Any] = load_rubric(rubric_path)
    if include_assurance_checks:
        rubric = assurance_rubric(rubric)

    req = TriageRequest(
        vendor_name=display_name,
        vendor_url=homepage_url,
        use_case=use_case,
        sensitive_data=sensitive_data,
        autonomous_writes=autonomous_writes,
        ai_applicable=ai_applicable,
        extra_urls=list(extra_urls or []),
        nvd_query=nvd_query,
        nvd_product_tokens=list(nvd_product_tokens or []),
    )

    deep_signals: dict[str, Any] = {}
    breach_history = None
    intelligence: dict[str, Any] = {}
    total_budget = max(float(time_budget), 1.0)
    if prefetched_documents is not None:
        documents = list(prefetched_documents)
        tls_posture = dict(prefetched_tls_posture or {})
        uk_ico_regs = extract_uk_ico_registrations(documents)
        deep_signals["named_subprocessors"] = extract_named_subprocessors(documents)
        deep_signals["policy_freshness"] = extract_policy_freshness(documents)
        deep_signals["bug_bounty_links"] = extract_bug_bounty_links(documents)
    else:
        if breach_catalogue is not None:
            breach_history = breach_catalogue.lookup(vendor, timeout=min(timeout, 4.0, time_budget))
            time_budget -= time.monotonic() - started
        crawl_budget = max(time_budget - 5.5, time_budget * 0.68) if include_intelligence else time_budget
        documents, tls_posture = collect_vendor_evidence(
            request=req,
            max_pages=max_pages,
            timeout=timeout,
            time_budget=crawl_budget,
            include_nvd=include_nvd,
            include_tls=include_tls,
            include_deep=include_deep,
            signals_out=deep_signals,
        )
        uk_ico_regs = deep_signals.get("uk_ico_registrations") or extract_uk_ico_registrations(documents)

    assurance_documents, trust_centre = extract_assurance_profile(
        documents,
        vendor_name=req.vendor_name,
        vendor_url=req.vendor_url,
    )
    if prefetched_intelligence is not None:
        intelligence = dict(prefetched_intelligence)
    elif prefetched_documents is None and include_intelligence:
        remaining = max(2.5, min(5.5, total_budget - (time.monotonic() - started)))
        try:
            intelligence = collect_intelligence(
                vendor_name=req.vendor_name,
                vendor_url=req.vendor_url,
                documents=documents,
                tls_posture=tls_posture,
                dns_posture=deep_signals.get("dns_posture", {}),
                statuspage_info=deep_signals.get("statuspage_info", {}),
                breach_history=breach_history,
                timeout=min(timeout, 3.5),
                time_budget=remaining,
            )
        except Exception:
            intelligence = {}
            deep_signals.setdefault("lookup_status", {})["intelligence"] = {
                "status": "unavailable",
                "source": "",
                "detail": "Threat intelligence unavailable, not checked",
            }

    sensitivity_signals = detect_data_sensitivity_signals(documents)
    tier = compute_tier(
        sensitive_data=req.sensitive_data,
        autonomous_writes=req.autonomous_writes,
        rubric=rubric,
        sensitivity_signals=sensitivity_signals,
    )
    findings = evaluate_all_checks(
        rubric=rubric,
        documents=documents,
        ai_applicable=req.ai_applicable,
        profile=(assurance_documents, trust_centre),
    )
    questions = generate_follow_up_questions(
        vendor_name=req.vendor_name,
        use_case=req.use_case,
        sensitive_data=req.sensitive_data or tier.auto_escalated,
        autonomous_writes=req.autonomous_writes,
        findings=findings,
        rubric=rubric,
    )

    result = TriageResult(
        vendor_name=req.vendor_name,
        vendor_slug=slugify(req.vendor_name),
        vendor_url=req.vendor_url,
        use_case=req.use_case,
        sensitive_data=req.sensitive_data,
        autonomous_writes=req.autonomous_writes,
        ai_applicable=req.ai_applicable,
        generated_at_london=now_london_str(),
        rubric_version=str(rubric.get("version", "1.1.0")),
        tier=tier,
        findings=findings,
        follow_up_questions=questions,
        documents=documents,
        breach_history=breach_history,
        tls_posture=tls_posture,
        uk_ico_registrations=uk_ico_regs,
        dns_posture=deep_signals.get("dns_posture", {}),
        discovered_subdomains=deep_signals.get("discovered_subdomains", []),
        subdomain_source=deep_signals.get("subdomain_source", ""),
        statuspage_info=deep_signals.get("statuspage_info", {}),
        companies_house_entities=deep_signals.get("companies_house_entities", []),
        named_subprocessors=deep_signals.get("named_subprocessors", {}),
        policy_freshness=deep_signals.get("policy_freshness", []),
        bug_bounty_links=deep_signals.get("bug_bounty_links", []),
        assurance_documents=assurance_documents,
        trust_centre={**{k: v for k, v in trust_centre.items() if k != "foreign"}, "skipped": deep_signals.get("skipped_stages", [])},
        intelligence=intelligence,
        lookup_status=deep_signals.get("lookup_status", {}),
    )
    if previous_dir is not None:
        result.snapshot_diff = compare_snapshot(result, previous_dir)
    result.elapsed_seconds = time.monotonic() - started
    return result
