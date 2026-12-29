"""Regression tests using short public excerpts and isolated vocabulary tests."""

from datetime import date, timedelta
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from supplier_triage import assurance as a
from supplier_triage.evaluator import assurance_rubric, evaluate_all_checks, _grade_assurance
from supplier_triage.models import FetchedDocument
from supplier_triage.rubric import load_rubric

SAMPLES = json.loads((Path(__file__).parent / "fixtures/assurance/public.json").read_text())


def sample(key):
    row = SAMPLES[key]
    url = row["url"]
    return FetchedDocument(url, url, 200, "ok", "Trust & Security", title=row.get("title", ""),
                           extracted_text=row["text"], is_pdf=url.endswith(".pdf"),
                           discovered_links=row.get("links", []))


def profile(*keys, **kwargs):
    items, centre = a.extract_assurance_profile([sample(k) for k in keys], **kwargs)
    return {i["type"]: i for i in items if i["status"] != "Missing"}, centre


def assess(*keys):
    rubric = assurance_rubric(load_rubric())
    return {f.check_id: f for f in evaluate_all_checks(rubric, [sample(k) for k in keys], False)}


class TestInventory(unittest.TestCase):
    def test_contract_and_missing(self):
        items, centre = a.extract_assurance_profile([])
        self.assertEqual(centre, {"platform": "", "url": "", "gated_documents": []})
        self.assertEqual(len(items), 21)
        for row in items:
            self.assertEqual(set(row), set("type label title status issuer identifier issued expires "
                                           "freshness url gated provenance summary confidence".split()))
            self.assertEqual(row["status"], "Missing")
            self.assertEqual(row["url"], "")
            self.assertIn("Ask Vendor", row["summary"])

    def test_pdf_is_not_registry_verification(self):
        row = profile("certificate")[0]["iso27001"]
        self.assertEqual((row["issuer"], row["identifier"]), ("BSI", "IS 760581"))
        self.assertEqual((row["issued"], row["expires"]), ("2023-03-01", "2026-02-28"))
        self.assertIn("Information security management system", row["summary"])
        self.assertEqual((row["status"], row["provenance"]), ("Found", "Public PDF"))

    def test_freshness(self):
        now = date.today()
        for days, expected in [(-1, "expired"), (0, "expiring_soon"), (30, "expiring_soon"), (31, "current")]:
            self.assertEqual(a.freshness(None, now + timedelta(days=days)), expected)
        self.assertEqual(a.freshness(None, None), "undated")
        self.assertEqual(a.freshness(now, None), "unknown")
        self.assertEqual(a.freshness(now - timedelta(days=366), None, annual=True), "expired")
        self.assertEqual(a.freshness(now + timedelta(days=1), None, annual=True), "unknown")

    def test_registry_match_is_exact(self):
        self.assertFalse(profile("registry", vendor_name="Google")[0])
        row = profile("registry", vendor_name="Google Workspace")[0]["csa_star"]
        self.assertEqual((row["status"], row["provenance"]), ("Verified", "Registry Verified"))
        self.assertEqual(row["url"], SAMPLES["registry"]["url"])

    @patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS"))
    @patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected request"))
    def test_gates_are_never_followed(self, *_):
        docs, trust = profile("reports", "reports")
        self.assertEqual(len(trust["gated_documents"]), 3)
        for gate in trust["gated_documents"]:
            self.assertEqual(gate["url"], SAMPLES["reports"]["links"][0][0])
            self.assertIn(gate["title"], gate["ask_question"])
            row = docs[gate["type"]]
            self.assertEqual((row["status"], row["gated"]), ("Gated", True))
            self.assertEqual(row["url"], SAMPLES["reports"]["url"])

    def test_mixed_catalogue(self):
        docs, trust = profile("mixed")
        self.assertEqual(trust["platform"], "Wolfia")
        self.assertEqual(trust["gated_documents"][0]["title"], "SOC 2 Type II Report")
        self.assertEqual(docs["iso27701"]["status"], "Found")
        self.assertEqual(docs["iso27001"]["gated"], False)
        self.assertFalse(profile("catalogue")[1]["gated_documents"])

    def test_platform_fingerprints(self):
        for brand in ("SafeBase", "Vanta", "Drata", "Whistic", "Conveyor", "OneTrust", "Secureframe"):
            tag = brand + " Trust Centre"
            self.assertEqual(a._portal("", tag), "Vanta Trust" if brand == "Vanta" else brand)

    def test_ignored_material(self):
        self.assertEqual(profile("denial", "integration")[0], {})
        for outcome in ("blocked", "js_shell", "http_error"):
            doc = sample("certificate")
            doc.outcome = outcome
            self.assertEqual(a.extract_assurance_profile([doc]), a.extract_assurance_profile([]))

    def test_vocabulary(self):
        for kind, (label, _) in a._TYPES.items():
            self.assertEqual(a._KIND.search(label).lastgroup, kind)
        for term, kind in [("SOC 2 bridge letter", "soc2"), ("CE Plus", "cyber_essentials"),
                           ("PCI DSS AOC", "pci_dss"), ("CREST attestation", "pen_test")]:
            self.assertEqual(a._KIND.search(term).lastgroup, kind)


class TestChecks(unittest.TestCase):
    def test_opt_in_and_non_ai(self):
        base = load_rubric()
        extended = assurance_rubric(base)
        self.assertEqual(extended, assurance_rubric(extended))
        self.assertEqual(extended["checks"][:18], base["checks"])
        findings = assess()
        self.assertEqual(list(findings), [f"C{n:02}" for n in range(1, 23)])
        for finding in list(findings.values())[18:]:
            self.assertEqual(finding.status, "ASK_VENDOR")
            self.assertFalse(finding.source_urls)

    def test_no_credit_for_gates_and_integrations(self):
        result = assess("reports", "integration")
        for cid in ("C20", "C21"):
            self.assertEqual(result[cid].status, "ASK_VENDOR")

    def test_claims_are_traceable(self):
        result = assess("testing", "plan")
        for cid, key in [("C21", "testing"), ("C22", "plan")]:
            f = result[cid]
            self.assertEqual((f.status, f.provenance), ("AMBER", "Self-Claimed"))
            self.assertEqual(f.source_urls, [SAMPLES[key]["url"]])
            self.assertIn(f.evidence_snippet, SAMPLES[key]["text"])

    def test_insurance_as_of_review_date(self):
        with patch.object(a, "date", wraps=date) as clock:
            for day, expected in [(date(2026, 1, 1), "GREEN"), (date(2026, 8, 1), "AMBER"),
                                  (date(2026, 9, 1), "RED")]:
                clock.today.return_value = day
                f = assess("insurance")["C19"]
                self.assertEqual(f.status, expected)
                self.assertIn("£25,000", f.detected_items)
                self.assertIn("American International Group UK Limited", f.detected_items)

    def test_control_requirements_in_isolation(self):
        # Token combinations only. No supplier or evidence URL is attributed to these tests.
        doc = FetchedDocument("", "", None, "", "")
        for kind, words, expected in [
            ("dlp_controls", "DLP monitoring endpoint email", "AMBER"),
            ("dlp_controls", "DLP blocking email SaaS", "GREEN"),
            ("incident_response", "IR plan tabletop breach notification", "GREEN"),
            ("incident_response", "IR plan tabletop", "AMBER"),
        ]:
            self.assertEqual(_grade_assurance(a.Evidence(kind, words, "", doc))[0], expected)
        doc.is_pdf = True
        words = "CREST penetration test attestation\nScope: API\nTest date: " + str(date.today())
        self.assertEqual(_grade_assurance(a.Evidence("pen_test", words, "", doc))[0], "GREEN")
