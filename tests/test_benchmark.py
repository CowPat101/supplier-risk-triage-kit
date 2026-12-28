"""Tests for the offline grading benchmark."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from benchmark.evaluate import FIXTURES, read_case, replay, summarise
from supplier_triage.rubric import load_rubric


class TestBenchmark(unittest.TestCase):
    def test_scoring_separates_scope_and_missing_evidence(self):
        rows = [
            {"check": "C01", "expected": "AMBER", "actual": "GREEN"},
            {"check": "C01", "expected": "ASK_VENDOR", "actual": "ASK_VENDOR"},
            {"check": "C12", "expected": "N/A", "actual": "N/A"},
            {"check": "C12", "expected": "GREEN", "actual": "ASK_VENDOR"},
        ]
        report = summarise(rows)
        self.assertEqual(report["applicable"], {"correct": 1, "total": 3})
        self.assertEqual(report["evidence"], {"correct": 0, "total": 2})
        self.assertEqual(report["scope"], {"correct": 1, "total": 1})
        self.assertEqual(report["per_check"]["C12"], {"correct": 0, "total": 1})
        self.assertEqual(report["confusions"], {"AMBER -> GREEN": 1, "GREEN -> ASK_VENDOR": 1})

    def test_rejects_incomplete_labels_bad_references_and_bad_sources(self):
        data = (FIXTURES / "cal.json").read_text(encoding="utf-8")
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            for change in [
                lambda c: c["labels"].pop("C01"),
                lambda c: c["labels"].update(C01=["GREEN", "missing"]),
                lambda c: c["labels"].update(C12=["GREEN", "audit"]),
                lambda c: c["labels"].update(C04=["ASK_VENDOR"]),
                lambda c: c["documents"][0].update(http_status=403),
                lambda c: c["documents"][0].update(url="https://127.0.0.1/"),
            ]:
                case = json.loads(data)
                change(case)
                path.write_text(json.dumps(case), encoding="utf-8")
                with self.assertRaises(ValueError):
                    read_case(path, load_rubric())

    def test_offline_replay_is_independent_of_labels(self):
        rubric = load_rubric()
        with patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS lookup")):
            paths = [*sorted(FIXTURES.glob("*.json")), *sorted(FIXTURES.with_name("validation").glob("*.json"))]
            cases = [read_case(p, rubric) for p in paths]
            rows = replay(cases, rubric)
            self.assertGreaterEqual(len(cases), 10)
            self.assertEqual(len(rows), len(cases) * len(rubric["checks"]))
            sources = {case["vendor"]: {d.final_url for d in docs} for case, docs, _ in cases}
            for row in rows:
                if row["actual"] not in ("ASK_VENDOR", "N/A"):
                    self.assertTrue(row["cited_urls"])
                    self.assertLessEqual(set(row["cited_urls"]), sources[row["vendor"]])
                else:
                    self.assertFalse(row["cited_urls"])
            case = cases[0]
            case[0]["labels"]["C01"][0] = "RED"
            self.assertEqual([r["actual"] for r in replay([case], rubric)],
                             [r["actual"] for r in rows if r["vendor"] == case[0]["vendor"]])
