"""Checks agree with the document rows, and fragments are not claims. Invented suppliers only."""

from datetime import date, timedelta
import unittest

from supplier_triage import assurance as a
from supplier_triage.evaluator import _c01_kind, assurance_rubric, evaluate_all_checks
from supplier_triage.models import FetchedDocument
from supplier_triage.rubric import load_rubric

SITE = "https://bramblewick.example"
FILLER = "This page describes how the service is run and what customers can expect from the team. " * 12
TODAY = date.today()
CERT = (f"Certificate of Registration\nThis is to certify that the management system of Bramblewick Ltd\n"
        f"complies with the requirements of ISO/IEC 27001:2022\n\nScope: Operation of the Bramblewick hosted platform\n\n"
        f"Certificate number: BW-551207\nIssue date: {TODAY - timedelta(days=100)}\nExpiry date: {TODAY + timedelta(days=900)}\n"
        f"Issued by: Northgate Certification Ltd\n")


def page(text, path="/security", title="Security"):
    url, body = SITE + path, f"{text}\n{FILLER}"
    return FetchedDocument(url, url, 200, "ok", "Trust & Security", title=title, extracted_text=body, char_count=len(body))


def cert():
    url = f"{SITE}/files/iso27001.pdf"
    return FetchedDocument(url, url, 200, "ok", "Trust & Security", title="iso27001.pdf", extracted_text=CERT, char_count=len(CERT),
                           is_pdf=True, pdf_metadata={"extracted_text_chars": len(CERT)})


def run(*docs, rows=None, name="Bramblewick"):
    profile = a.extract_assurance_profile(list(docs), vendor_name=name, vendor_url=SITE)
    if rows is not None:
        profile = (rows, profile[1])
    found = {f.check_id: f for f in evaluate_all_checks(assurance_rubric(load_rubric()), list(docs), True, profile)}
    return found, [r for r in profile[0] if r["status"] in (a.PUBLIC, a.GATED, a.CLAIM)]


def credited(finding):
    return {_c01_kind(i) for i in finding.detected_items} - {""}


class TestClaimVersusDocument(unittest.TestCase):
    def test_claim_naming_an_auditor_is_amber(self):
        f, rows = run(page("Bramblewick is certified through an independent third-party audit with A-LIGN for SOC 2 Type II and ISO 27001."))
        self.assertEqual({r["status"] for r in rows if r["type"] in a.CERTS}, {a.CLAIM})
        c = f["C01"]
        self.assertEqual(c.status, "AMBER")
        self.assertIn("Self-claimed only", c.summary)
        self.assertIn("Request the current certificate or report", c.summary)
        self.assertNotIn("formal assurance", c.summary)

    def test_offered_on_request_is_amber(self):
        f, rows = run(page("Our SOC 2 Type II report is available upon request under NDA."))
        self.assertIn(a.GATED, {r["status"] for r in rows})
        self.assertEqual(f["C01"].status, "AMBER")
        self.assertIn("Offered on request: SOC 2 Type II", f["C01"].summary)

    def test_public_certificate_is_green_and_keeps_claims_apart(self):
        doc = cert()
        f, _ = run(doc, page("We commission an independent penetration test every year."))
        c = f["C01"]
        self.assertEqual(c.status, "GREEN")
        self.assertEqual(c.source_urls[0], doc.final_url)
        self.assertIn("Public certificate or report found for ISO/IEC 27001.", c.summary)
        self.assertIn("Self-claimed only, no document found: Penetration Testing.", c.summary)

    def test_expired_certificate_is_not_green(self):
        r = a.row("iso27001", "ISO 27001 certificate", a.PUBLIC, SITE + "/old.pdf", "", "Public PDF", freshness="expired")
        f, _ = run(page("Hello."), rows=[r])
        self.assertEqual(f["C01"].status, "AMBER")
        self.assertIn("Expired", f["C01"].summary)

    def test_disclosure_claim_is_not_called_verified(self):
        f, _ = run(page("We maintain a bug bounty program for outside researchers."))
        self.assertNotIn("verified", f["C08"].summary)
        self.assertIn("no public policy document", f["C08"].summary)


class TestChecksMatchRows(unittest.TestCase):
    def test_item_without_a_row_is_dropped(self):
        f, _ = run(page("We have a third-party security assessment of the platform each spring."), rows=[])
        self.assertEqual(f["C01"].status, "ASK_VENDOR")
        self.assertEqual(f["C01"].detected_items, [])

    def test_only_rows_are_credited(self):
        doc = page("We are ISO 27001 certified and we commission an independent penetration test every year.")
        _, rows = run(doc)
        f, kept = run(doc, rows=[r for r in rows if r["type"] == "iso27001"])
        self.assertEqual(credited(f["C01"]), {"iso27001"})
        self.assertNotIn("Penetration", f["C01"].summary)

    def test_rows_the_evaluator_missed_are_credited(self):
        r = a.row("pen_test", "Penetration testing", a.CLAIM, SITE + "/security", "We run annual penetration tests.", "Vendor web page")
        f, _ = run(page("Hello."), rows=[r])
        self.assertEqual((f["C01"].status, credited(f["C01"])), ("AMBER", {"pen_test"}))
        self.assertEqual(f["C21"].status, "AMBER")

    def test_missing_documents_are_described_as_references(self):
        f, _ = run(page("Our GDPR Data Processing Agreement incorporates the UK Addendum.\nWe run daily backups and offer a 99.95% uptime SLA."), rows=[])
        self.assertNotIn("DPA", f["C03"].detected_items)
        self.assertNotIn("BCP/DR", f["C07"].detected_items)
        self.assertIn("no public DPA document", f["C03"].summary)


class TestFragments(unittest.TestCase):
    def kinds(self, text, name="Bramblewick"):
        return {r["type"] for r in run(page(text, "/legal/data-processing-addendum", "Data Processing Addendum"), name=name)[1]}

    def test_fragment_is_not_a_row(self):
        for text in ("incident and incident response process.", "and the disaster recovery arrangements.", "iso 27001 and soc 2 matters."):
            with self.subTest(text=text):
                self.assertFalse(self.kinds(text) & {"incident_response", "bcp_dr", "iso27001", "soc2"})

    def test_name_alone_is_not_a_claim(self):
        self.assertNotIn("incident_response", self.kinds("Records about the Bramblewick account and incident response process."))
        self.assertNotIn("incident_response", self.kinds("Notes on an incident and incident response process.", name="Incident"))

    def test_wrapped_description_of_people_is_not_a_claim(self):
        text = ("Customer personnel and any other individuals involved in an incident, including in the start of an\n"
                "incident and incident response process.")
        self.assertNotIn("incident_response", self.kinds(text))

    def test_complete_statements_still_count(self):
        self.assertIn("incident_response", self.kinds("We maintain a documented incident response plan."))
        self.assertIn("bcp_dr", self.kinds("Upon request, Bramblewick Labs will provide a summary of its disaster recovery plan."))
        self.assertIn("vuln_disclosure", self.kinds("Bramblewick runs an ongoing bug bounty program."))
        self.assertIn("incident_response", self.kinds("Bramblewick maintains a documented and regularly reviewed\nincident response plan."))


if __name__ == "__main__":
    unittest.main()
