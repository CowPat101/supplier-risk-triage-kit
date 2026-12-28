"""Compare public observations in two srtk reports without fetching saved URLs."""

from __future__ import annotations

from datetime import date, datetime, timedelta
import json
from pathlib import Path
import re
from typing import Any

from .collector import ssrf_block_reason
from .discovery import POLICY_DATE_CUE_RE
from .models import TriageResult

_MAX_BYTES = 4 * 1024 * 1024
_FIELDS = {"DMARC", "SPF", "Service status", "Document date"}


def _observations(dns: dict, status: dict, policies: list) -> dict[tuple[str, str], str]:
    """Use comparable values only. Missing DNS answers can also mean a timeout."""
    rows = {}
    for label, value, url, allowed in (
        ("DMARC", dns.get("dmarc_policy"), dns.get("dmarc_source_url"),
         ("reject", "quarantine", "none")),
        ("SPF", dns.get("spf_policy"), dns.get("source_url"),
         ("hardfail (-all)", "softfail (~all)", "neutral (?all)")),
        ("Service status", status.get("indicator"), status.get("api_url"),
         ("none", "minor", "major", "critical", "maintenance")),
    ):
        if value in allowed and isinstance(url, str) and url:
            rows[label, url] = value
    for policy in policies:
        if not isinstance(policy, dict):
            continue
        url, value = policy.get("url"), policy.get("date_iso")
        if not isinstance(url, str) or not url or not isinstance(value, str):
            continue
        try:
            day = date.fromisoformat(value).isoformat()
        except ValueError:
            continue
        # The existing freshness parser assigns day 1 to month-only dates.
        text = policy.get("matched_text")
        cue = POLICY_DATE_CUE_RE.fullmatch(text) if isinstance(text, str) else None
        rows["Document date", url] = day[:7] if cue and cue.group("my_y") else day
    return rows


def _utc_minute(timestamp: str) -> datetime:
    local, zone = timestamp.rsplit(" ", 1)
    if zone not in ("GMT", "BST", "UTC"):
        raise ValueError("Unknown time zone")
    return datetime.strptime(local, "%Y-%m-%d %H:%M") - timedelta(hours=int(zone == "BST"))


def compare_snapshot(result: TriageResult, previous_dir: Path) -> dict[str, Any]:
    """Read only the same supplier's earlier JSON. Never treat lost coverage as a change."""
    gap = {"status": "ASK_VENDOR", "comparisons": [], "change_count": None}
    try:
        with (previous_dir / f"{result.vendor_slug}.json").open("rb") as fh:
            raw = fh.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            return {**gap, "reason": "snapshot_too_large"}
        old = json.loads(raw)
    except (OSError, ValueError, RecursionError):
        return {**gap, "reason": "snapshot_unavailable"}
    if not isinstance(old, dict) or old.get("vendor_url") != result.vendor_url:
        return {**gap, "reason": "supplier_mismatch"}
    timestamp = old.get("generated_at_london")
    if not (
        isinstance(timestamp, str) and isinstance(old.get("dns_posture"), dict)
        and isinstance(old.get("statuspage_info"), dict) and isinstance(old.get("policy_freshness"), list)
    ):
        return {**gap, "reason": "invalid_snapshot"}
    try:
        if _utc_minute(timestamp) > _utc_minute(result.generated_at_london):
            return {**gap, "reason": "future_snapshot"}
    except (ValueError, OverflowError):
        return {**gap, "reason": "invalid_snapshot"}

    before = _observations(old["dns_posture"], old["statuspage_info"], old["policy_freshness"])
    after = _observations(result.dns_posture, result.statuspage_info, result.policy_freshness)
    comparisons = []
    missing = {label for label, _ in before.keys() ^ after.keys()}
    for key in sorted(before.keys() & after.keys()):
        label, url = key
        if (ssrf_block_reason(url, resolve=False) or re.search(r"[\s<>\\]", url)
                or (label == "Document date" and len(before[key]) != len(after[key]))):
            missing.add(label)
            continue
        comparisons.append({
            "field": label, "source_url": url, "before": before[key], "after": after[key],
            "changed": before[key] != after[key],
        })
    if not comparisons:
        return {**gap, "reason": "no_common_evidence", "previous_at_london": timestamp}
    missing.update(_FIELDS - {row["field"] for row in comparisons})
    changes = sum(row["changed"] for row in comparisons)
    return {
        "previous_at_london": timestamp,
        "status": "REVIEW" if changes else "NO_OBSERVED_CHANGE",
        "comparisons": comparisons,
        "change_count": changes,
        "ask_vendor": sorted(missing),
    }
