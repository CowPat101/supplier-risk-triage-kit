"""High-level orchestration engine tying collection, tiering, evaluation, and reporting together."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any

from .collector import (
    collect_vendor_evidence,
    extract_uk_ico_registrations,
    fetch_url,
    normalise_vendor_input,
    now_london_str,
    slugify,
)
from .evaluator import detect_data_sensitivity_signals, evaluate_all_checks
from .models import FetchedDocument, TriageRequest, TriageResult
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
    prefetched_documents: list[FetchedDocument] | None = None,
    prefetched_tls_posture: dict[str, Any] | None = None,
) -> TriageResult:
    """Execute end-to-end public-evidence supplier risk triage."""
    started = time.monotonic()
    inferred_name, homepage_url = normalise_vendor_input(vendor)
    display_name = (vendor_name or inferred_name).strip()
    rubric: dict[str, Any] = load_rubric(rubric_path)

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

    if prefetched_documents is not None:
        documents = list(prefetched_documents)
        tls_posture = dict(prefetched_tls_posture or {})
    else:
        documents, tls_posture = collect_vendor_evidence(
            req,
            max_pages=max_pages,
            timeout=timeout,
            time_budget=time_budget,
            include_nvd=include_nvd,
            include_tls=include_tls,
        )

    # Extract UK ICO registration numbers from verified fetched pages and surface register link
    uk_ico_regs = extract_uk_ico_registrations(documents)
    if uk_ico_regs:
        existing_urls = {d.final_url for d in documents}
        for reg in uk_ico_regs[:2]:
            reg_url = reg["register_url"]
            if reg_url in existing_urls:
                continue
            rem = max(0.0, (started + time_budget) - time.monotonic())
            if prefetched_documents is None and rem >= 2.0:
                ico_doc = fetch_url(reg_url, timeout=min(4.0, rem), discovery_source="uk_ico_register")
                ico_doc.category = "Privacy & DPA"
                ico_doc.platform_tag = f"UK ICO Register ({reg['reference']})"
                documents.append(ico_doc)
            else:
                documents.append(
                    FetchedDocument(
                        requested_url=reg_url,
                        final_url=reg_url,
                        http_status=None,
                        outcome="ok" if prefetched_documents is not None else "error",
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
    )
    questions = generate_follow_up_questions(
        vendor_name=req.vendor_name,
        use_case=req.use_case,
        sensitive_data=req.sensitive_data or tier.auto_escalated,
        autonomous_writes=req.autonomous_writes,
        findings=findings,
        rubric=rubric,
    )

    elapsed = time.monotonic() - started
    return TriageResult(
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
        elapsed_seconds=elapsed,
        tls_posture=tls_posture,
        uk_ico_registrations=uk_ico_regs,
    )
