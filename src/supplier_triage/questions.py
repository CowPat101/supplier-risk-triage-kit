"""Prioritised 3-5 targeted follow-up question generator."""

from __future__ import annotations

from typing import Any

from .models import CheckFinding, FollowUpQuestion


SEVERITY_BONUS = {
    "RED": 100,
    "ASK_VENDOR": 60,
    "AMBER": 30,
    "GREEN": 0,
}


def generate_follow_up_questions(
    vendor_name: str,
    use_case: str,
    sensitive_data: bool,
    autonomous_writes: bool,
    findings: list[CheckFinding],
    rubric: dict[str, Any],
    min_questions: int = 3,
    max_questions: int = 5,
) -> list[FollowUpQuestion]:
    """Select 3 to 5 highest-priority follow-up questions grounded in actual gaps."""
    checks_by_id = {c["id"]: c for c in rubric["checks"]}
    clean_use_case = use_case.strip() or "our intended business use case"

    scored_gaps: list[tuple[int, int, CheckFinding]] = []
    scored_greens: list[tuple[int, int, CheckFinding]] = []

    for f in findings:
        if f.status == "N/A":
            continue
        cfg = checks_by_id.get(f.check_id)
        if not cfg:
            continue
        prio = cfg.get("priority", {})
        context_weight = int(prio.get("base", 5))
        if sensitive_data:
            context_weight += int(prio.get("sensitive_data_boost", 0))
        if autonomous_writes:
            context_weight += int(prio.get("autonomous_writes_boost", 0))

        # Elevate self-claimed unverified ISO/Cyber Essentials certs so evaluators always request the formal certificate PDF
        extra_boost = 42 if (f.check_id == "C01" and "Self-claimed (unverified)" in f.detected_items) else 0
        total_score = SEVERITY_BONUS.get(f.status, 0) + context_weight + extra_boost

        if f.status in ("RED", "ASK_VENDOR", "AMBER"):
            scored_gaps.append((total_score, -f.number, f))
        else:
            scored_greens.append((context_weight, -f.number, f))

    scored_gaps.sort(reverse=True)
    selected = scored_gaps[:max_questions]

    if len(selected) < min_questions:
        scored_greens.sort(reverse=True)
        needed = min_questions - len(selected)
        selected.extend(scored_greens[:needed])

    questions: list[FollowUpQuestion] = []
    for score, _, finding in selected:
        cfg = checks_by_id[finding.check_id]
        if finding.check_id == "C01" and "Self-claimed (unverified)" in finding.detected_items:
            certs_str = ", ".join(c for c in finding.detected_items if c != "Self-claimed (unverified)")
            q_text = (
                f"{vendor_name} references {certs_str} on public web pages without a published certificate PDF; "
                "please provide the current certificate PDF(s), certifying body/registrar, certificate number, scope statement, and expiry date."
            )
        else:
            template = str(cfg["question_template"])
            q_text = template.format(vendor=vendor_name, use_case=clean_use_case)
        questions.append(
            FollowUpQuestion(
                check_id=finding.check_id,
                check_name=finding.name,
                status=finding.status,
                priority_score=score,
                question=q_text,
            )
        )

    return questions


def questions_for_missing_evidence(
    vendor_name: str,
    use_case: str,
    findings: list[dict[str, Any]],
    rubric: dict[str, Any],
) -> dict[str, str]:
    """Return the rubric question for every check without public evidence."""
    checks = {c["id"]: c for c in rubric["checks"]}
    clean_use_case = (use_case or "").strip() or "our intended business use case"
    out: dict[str, str] = {}
    for f in findings:
        cid = f.get("check_id")
        if f.get("status") == "ASK_VENDOR" and cid in checks:
            template = checks[cid].get("question_template")
            if template:
                out[cid] = str(template).format(vendor=vendor_name, use_case=clean_use_case)
    return out
