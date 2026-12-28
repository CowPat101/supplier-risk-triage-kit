"""Unit tests for the srtk CLI parser and shorthand routing."""

from __future__ import annotations

import unittest

from supplier_triage.cli import _parse_formats, build_parser


class TestCLI(unittest.TestCase):
    def test_triage_parser_flags(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            [
                "triage",
                "openai.com",
                "--use-case",
                "Autonomous coding agent",
                "--sensitive-data",
                "--autonomous-writes",
                "--no-ai",
                "--extra-url",
                "https://openai.com/security-and-privacy/",
                "--extra-url",
                "https://openai.com/policies/data-processing-addendum/",
                "--output-dir",
                "out",
                "--format",
                "md,html",
                "--bundle-zip",
            ]
        )
        self.assertEqual(args.command, "triage")
        self.assertEqual(args.vendor, "openai.com")
        self.assertTrue(args.sensitive_data)
        self.assertTrue(args.autonomous_writes)
        self.assertTrue(args.no_ai)
        self.assertEqual(len(args.extra_url), 2)
        self.assertTrue(args.bundle_zip)

    def test_benchmark_and_serve_parsers(self) -> None:
        parser = build_parser()
        b_args = parser.parse_args(["benchmark", "--config", "benchmark/vendors.json", "--output-dir", "benchmark/output"])
        self.assertEqual(b_args.command, "benchmark")
        self.assertEqual(b_args.config, "benchmark/vendors.json")

        s_args = parser.parse_args(["serve", "--port", "8080"])
        self.assertEqual(s_args.command, "serve")
        self.assertEqual(s_args.port, 8080)

    def test_format_validation(self) -> None:
        self.assertEqual(_parse_formats("md,html"), {"md", "html"})
        self.assertEqual(_parse_formats("md"), {"md"})
        with self.assertRaises(ValueError):
            _parse_formats("xml")


if __name__ == "__main__":
    unittest.main()
