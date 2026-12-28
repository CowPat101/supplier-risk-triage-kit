"""Unit tests for the rubric schema and deterministic tiering engine."""

from __future__ import annotations

import unittest

from supplier_triage.rubric import compute_tier, load_rubric


class TestRubricAndTiering(unittest.TestCase):
    def setUp(self) -> None:
        self.rubric = load_rubric()

    def test_rubric_contains_18_checks_and_4_groups(self) -> None:
        checks = self.rubric["checks"]
        self.assertEqual(len(checks), 18)
        ids = [c["id"] for c in checks]
        self.assertEqual(ids, [f"C{i:02d}" for i in range(1, 19)])
        groups = {c["group"] for c in checks}
        self.assertEqual(
            groups,
            {
                "Core TPRM & Governance",
                "Security & Resilience",
                "Privacy & Supply Chain",
                "AI & Agentic Controls",
            },
        )
        ai_checks = [c["id"] for c in checks if c["ai_only"]]
        self.assertEqual(ai_checks, ["C12", "C13", "C14", "C15", "C16", "C17", "C18"])

    def test_tier_3_fast_track(self) -> None:
        decision = compute_tier(sensitive_data=False, autonomous_writes=False, rubric=self.rubric)
        self.assertEqual(decision.level, 3)
        self.assertEqual(decision.tier_id, "tier_3")
        self.assertIn("Fast-Track", decision.label)

    def test_tier_2_targeted_review(self) -> None:
        decision = compute_tier(sensitive_data=True, autonomous_writes=False, rubric=self.rubric)
        self.assertEqual(decision.level, 2)
        self.assertEqual(decision.tier_id, "tier_2")
        self.assertIn("Targeted Review", decision.label)

    def test_tier_1_deep_review_autonomous_writes(self) -> None:
        d1 = compute_tier(sensitive_data=True, autonomous_writes=True, rubric=self.rubric)
        d2 = compute_tier(sensitive_data=False, autonomous_writes=True, rubric=self.rubric)
        self.assertEqual(d1.level, 1)
        self.assertEqual(d2.level, 1)
        self.assertIn("Deep Review", d1.label)
        self.assertIn("assume-breach", d1.review_action.lower())


if __name__ == "__main__":
    unittest.main()
