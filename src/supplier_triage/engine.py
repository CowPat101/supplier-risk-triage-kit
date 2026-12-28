"""High-level orchestration engine tying collection, tiering, evaluation, and reporting together."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any

from .collector import collect_vendor_evidence, normalise_vendor_input, now_london_str, slugify
from .evaluator import evaluate_all_checks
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
    max_pages: int = 20,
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

    tier = compute_tier(
        sensitive_data=req.sensitive_data,
        autonomous_writes=req.autonomous_writes,
        rubric=rubric,
    )
    findings = evaluate_all_checks(
        rubric=rubric,
        documents=documents,
        ai_applicable=req.ai_applicable,
    )
    questions = generate_follow_up_questions(
        vendor_name=req.vendor_name,
        use_case=req.use_case,
        sensitive_data=req.sensitive_data,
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
    )
