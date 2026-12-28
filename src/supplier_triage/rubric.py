"""Rubric loader and deterministic tiering engine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import TierDecision


def default_rubric_path() -> Path:
    """Locate rubric/rubric.json relative to the package or working directory."""
    pkg_root = Path(__file__).resolve().parents[2]
    candidates = [
        pkg_root / "rubric" / "rubric.json",
        Path.cwd() / "rubric" / "rubric.json",
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError("Could not locate rubric/rubric.json")


def load_rubric(path: Path | str | None = None) -> dict[str, Any]:
    rubric_path = Path(path) if path else default_rubric_path()
    with rubric_path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if "tiers" not in data or "checks" not in data:
        raise ValueError(f"Invalid rubric structure in {rubric_path}")
    return data


def compute_tier(
    sensitive_data: bool,
    autonomous_writes: bool,
    rubric: dict[str, Any] | None = None,
) -> TierDecision:
    """Deterministically assign Tier 1, Tier 2, or Tier 3 based on use-case flags."""
    rubric_data = rubric or load_rubric()
    tiers_by_level = {int(t["level"]): t for t in rubric_data["tiers"]}

    if autonomous_writes:
        tier_cfg = tiers_by_level[1]
        if sensitive_data:
            rationale = (
                "Assigned Tier 1 (Deep Review) because the intended use case involves "
                "autonomous write actions alongside sensitive or internal data."
            )
        else:
            rationale = (
                "Assigned Tier 1 (Deep Review) because the intended use case permits "
                "autonomous write actions or high-impact agentic execution."
            )
    elif sensitive_data:
        tier_cfg = tiers_by_level[2]
        rationale = (
            "Assigned Tier 2 (Targeted Review) because the supplier touches internal "
            "or sensitive data without autonomous write actions."
        )
    else:
        tier_cfg = tiers_by_level[3]
        rationale = (
            "Assigned Tier 3 (Fast-Track) because the use case involves neither "
            "sensitive data nor autonomous write actions."
        )

    return TierDecision(
        tier_id=str(tier_cfg["id"]),
        level=int(tier_cfg["level"]),
        label=str(tier_cfg["label"]),
        summary=str(tier_cfg["summary"]),
        review_action=str(tier_cfg["review_action"]),
        rationale=rationale,
    )
