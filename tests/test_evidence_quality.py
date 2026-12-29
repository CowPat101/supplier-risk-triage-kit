"""False comfort, request access, unread centres, certificate facts and coverage. Invented suppliers only."""

from datetime import date, timedelta
import unittest
from unittest.mock import patch

from supplier_triage import assurance as a, browser, catalogue, collector, crawl
from supplier_triage.evaluator import _usable_docs, assurance_rubric, evaluate_all_checks
from supplier_triage.facts import document_facts
from supplier_triage.models import FetchedDocument, TriageRequest
from supplier_triage.rubric import load_rubric

SITE = "https://fernmoor.example"
FILLER = "This page describes how the service is run and what customers can expect from the team. " * 12
TODAY = date.today()


def cert_text(expires=None, issued=None):
    expires = expires or TODAY + timedelta(days=700)
    issued = issued or TODAY - timedelta(days=390)
    return ("Certificate of Registration\nThis is to certify that the management system of Fernmoor Ltd\n"
            "complies with the requirements of ISO/IEC 27001:2022\n\nScope: Operation of the Fernmoor hosted platform\n\n"
            f"Certificate number: FM-771204\nIssue date: {issued}\nExpiry date: {expires}\nIssued by: Northgate Certification Ltd\n")


def page(path, text, title="Security", links=(), **kw):
    url = path if path.startswith("http") else SITE + path
    body = f"{text}\n{FILLER}"
    return FetchedDocument(url, url, 200, "ok", "Trust & Security", title=title, extracted_text=body, char_count=len(body),
                           discovered_links=[(h, l, False) for h, l in links], **kw)


def pdf(name, text, **kw):
    url = name if name.startswith("http") else f"{SITE}/files/{name}"
    return FetchedDocument(url, url, 200, "ok", "Trust & Security", title=url.rsplit("/", 1)[-1], extracted_text=text, char_count=len(text),
                           is_pdf=True, pdf_metadata={"extracted_text_chars": len(text)}, **kw)


def profile(*docs):
    return a.extract_assurance_profile(list(docs), vendor_name="Fernmoor", vendor_url=SITE)


def rows(*docs):
    return {r["type"]: r for r in reversed(profile(*docs)[0]) if r["status"] in (a.PUBLIC, a.GATED, a.CLAIM)}


def c01(*docs):
    return {f.check_id: f for f in evaluate_all_checks(assurance_rubric(load_rubric()), list(docs), True, profile(*docs))}["C01"]


def crawl_site(pages, max_pages=12, sitemaps=None):
    """Run the crawler against a dict of url -> (title, text, links) or a FetchedDocument."""
    asked = []

    def fetch(url, timeout=6.0, ssl_context=None, discovery_source=""):
        key = url.rstrip("/")
        asked.append(key)
        hit = pages.get(key)
        if hit is None:
            return FetchedDocument(url, url, 404, "http_error", "Other", discovery_source=discovery_source)
        if isinstance(hit, FetchedDocument):
            hit.discovery_source = discovery_source
            return hit
        if isinstance(hit, Exception):
            return FetchedDocument(url, url, None, "timeout", "Other", discovery_source=discovery_source)
        title, text, links = hit
        return page(url, text, title, links, discovery_source=discovery_source)

    def sitemap(url, *args, **kw):
        return (sitemaps or {}).get(url.rstrip("/"), [])

    with patch.object(collector, "fetch_url", side_effect=fetch), patch.object(collector, "discover_sitemap_urls", side_effect=sitemap), \
            patch.object(browser, "available", return_value=False):
        docs, _ = collector.collect_vendor_evidence(TriageRequest(vendor_name="Fernmoor", vendor_url=SITE), max_pages=max_pages, timeout=2,
                                                    time_budget=10, include_nvd=False, include_tls=False, include_deep=False)
    return docs, asked


class TestFalseComfort(unittest.TestCase):
    def test_explainer_store_and_search_pages_are_not_documents(self):
        for path, title in (("/security-101/topic/information-security", "What is Information Security?"),
                            ("/glossary/bug-bounty", "Bug bounty"),
                            ("/library/information-security", "What is information security?"),
                            ("/search?q=security", "Fernmoor"),
                            ("/maker/bug-bounty-programs", "Bug Bounty Programs Extension for Fernmoor"),
                            ("/compliance-guide/incident-response-plan", "Incident response plan")):
            got = rows(page(path, "We maintain an incident response plan. Fernmoor is ISO 27001 certified.", title))
            self.assertEqual(got, {}, path)

    def test_crawler_skips_those_pages(self):
        for path in ("/security-101/topic/information-security", "/cyber-insurance-guide", "/search?q=security", "/press-releases/our-security",
                     "/files/health-insurance-contact-centre"):
            self.assertEqual(crawl.classify(SITE + path)[1], 0, path)
        self.assertGreater(crawl.classify(SITE + "/security")[1], 80)

    def test_insurance_marketing_is_not_cover(self):
        self.assertNotIn("cyber_insurance", rows(pdf("voice-tools-for-health-insurance.pdf", "How insurers can answer more calls. " * 20)))
        self.assertEqual(a.kinds_in("Health insurance", True), [])
        self.assertIn("cyber_insurance", a.kinds_in("Insurance certificate", True))
        offer = page("/resources/fernmoor-cyber-insurance-program", "Fernmoor & Oakline: Cyber Insurance Program\nCyber insurance\nLower your cyber insurance premiums with our partner.",
                     title="Fernmoor & Oakline: Cyber Insurance Program")
        self.assertNotIn("cyber_insurance", rows(offer))
        self.assertIn("cyber_insurance", rows(page("/security", "We maintain cyber insurance coverage for the service.")))

    def test_standards_body_guidance_is_not_a_certificate(self):
        link = "https://docs.paymentstandards.example/PCI-DSS-guidance.pdf"
        src = page("/security", "Card payments.", links=[(link, "PCI DSS")])
        self.assertNotIn("pci_dss", rows(src))
        doc = pdf(link, "Guidance for merchants on responding to incidents. " * 10, discovery_source="pdf_link", link_title="PCI DSS")
        self.assertNotIn("pci_dss", rows(src, doc))

    def test_other_hosts_file_must_name_the_supplier(self):
        link = "https://elsewhere.example/iso27001.pdf"
        doc = pdf(link, cert_text().replace("Fernmoor", "Otherco"), discovery_source="pdf_link")
        self.assertNotIn("iso27001", rows(page("/security", "Our certificates.", links=[(link, "ISO 27001")]), doc))

    def test_general_guidance_is_not_a_claim(self):
        for text in ("Most businesses now maintain a documented incident response plan.",
                     "Insurers expect documented incident response plans and regular penetration testing.",
                     "Organisations should have a business continuity plan in place.",
                     "ISO 42001 takes a similar approach for organisations seeking certification."):
            self.assertEqual(set(rows(page("/security", text))) - {"security_policy"}, set(), text)
        self.assertIn("bcp_dr", rows(page("/security", "We maintain a business continuity plan that is tested annually.")))

    def test_expired_certificate_is_marked_and_not_green(self):
        doc = pdf("iso27001.pdf", cert_text(TODAY - timedelta(days=20), TODAY - timedelta(days=1100)))
        r = rows(doc)["iso27001"]
        self.assertEqual(r["freshness"], "expired")
        self.assertIn("Expired", r["summary"])
        self.assertNotEqual(c01(doc).status, "GREEN")
        self.assertEqual(c01(pdf("iso27001.pdf", cert_text())).status, "GREEN")

    def test_expired_certificate_is_not_check_evidence(self):
        old = pdf("iso-27001.pdf", cert_text(TODAY - timedelta(days=30), TODAY - timedelta(days=1100)))
        self.assertEqual(_usable_docs(a.mark_documents([old], profile(old))), [])
        new = pdf("iso-27001.pdf", cert_text())
        self.assertEqual(len(_usable_docs(a.mark_documents([new], profile(new)))), 1)

    def test_ambiguous_but_past_expiry_is_expired(self):
        text = cert_text().replace(f"Issue date: {TODAY - timedelta(days=390)}", "Issue date: 04/03/2019").replace(f"Expiry date: {TODAY + timedelta(days=700)}", "Expiry date: 03/03/2022")
        doc = pdf("iso27001.pdf", text)
        self.assertEqual(rows(doc)["iso27001"]["freshness"], "expired")
        self.assertNotEqual(c01(doc).status, "GREEN")


class TestRequestAccess(unittest.TestCase):
    def test_wording(self):
        for text in ("Our SOC 2 Type II report is available on request.",
                     "If you would like access to our SOC 2 report, please sign our NDA.",
                     "Access to the SOC 2 report requires an NDA.",
                     "Our SOC 2 Type II report is available through our Trust Center.",
                     "To request the SOC 2 report, go to trust.fernmoor.example.",
                     "Fernmoor is SOC 2 certified. The report is available on request.",
                     "How can I get your SOC 2 report?\nCustomers can request it under NDA.",
                     "On your written request we will provide a copy of our SOC 2 report."):
            self.assertEqual(rows(page("/security", text)).get("soc2", {}).get("status"), a.GATED, text)

    def test_page_level_statement(self):
        got = rows(page("/security", "We are ISO 27001 certified.\nCertificates and reports are available on request."))
        self.assertEqual(got["iso27001"]["status"], a.GATED)

    def test_split_statement(self):
        got = rows(page("/security", "The SOC 3 report is public; our SOC 2 report requires an NDA."))
        self.assertEqual(got["soc2"]["status"], a.GATED)
        self.assertNotEqual(got.get("soc3", {}).get("status"), a.GATED)

    def test_dpa_on_request(self):
        self.assertEqual(rows(page("/gdpr", "Fernmoor offers a Data Processing Agreement on request.", "GDPR"))["dpa"]["status"], a.GATED)
        self.assertNotIn("dpa", rows(page("/security", "Audits are available on request, for details see our Data Processing Addendum.")))

    def test_page_data_flags(self):
        for obj in ({"availability": "on_request"}, {"availableOnRequest": True}, {"accessLevel": "under NDA"}):
            self.assertEqual(catalogue.access_of(obj), "gated", obj)

    def test_unread_centre_does_not_imply_access(self):
        got = rows(page("/security", "Fernmoor is SOC 2 Type II certified.", links=[("https://fernmoor.safebase.us/", "Trust")]))
        self.assertEqual(got["soc2"]["status"], a.CLAIM)
        self.assertIn("check the trust centre", got["soc2"]["summary"].lower())


class TestUnreadCentres(unittest.TestCase):
    HOSTS = ("https://fernmoor.safebase.us/", "https://fernmoor.safebase.io/", "https://app.eu.vanta.com/fernmoor/trust/abc",
             "https://fernmoor.drata.eu/", "https://fernmoor.wolfia.com/")

    def test_every_variant_is_barred_and_flagged(self):
        for url in self.HOSTS:
            with patch("urllib.request.urlopen") as opened, patch.object(collector, "ssrf_block_reason", return_value=None):
                doc = collector.fetch_url(url)
            self.assertFalse(opened.called, url)
            self.assertTrue(doc.terms_url and doc.platform_tag, url)
            _, centre = profile(page("/security", "Security.", links=[(url, "Learn more")]))
            self.assertEqual(centre["status"], a.UNREAD, url)
            self.assertTrue(centre["unread"][0]["terms_url"])

    def test_link_in_plain_text(self):
        _, centre = profile(page("/dpa", "See https://fernmoor.safebase.us/ for details.", "Data Processing Agreement"))
        self.assertEqual(centre["status"], a.UNREAD)

    def test_custom_domain_on_variant(self):
        u = "https://trust.fernmoor.example/"
        html = f"<html><head><title>Trust</title><script src='https://cdn.safebase.us/a.js'></script></head><body><div id='root'></div><!--{'x' * 800}--></body></html>"
        self.assertTrue(collector.page_from_html(u, u, html).terms_url)

    def test_login_gated_profile(self):
        url = "https://public-profile.whistic.com/1234-abcd"
        _, centre = profile(page("/security", "Security.", links=[(url, "Security profile")]))
        self.assertEqual((centre["status"], centre["url"]), (a.UNREAD, url))
        self.assertIn("login", centre["reason"])

    def test_marketing_and_subprocessor_links_ignored(self):
        self.assertEqual(profile(page("/legal/subprocessors", "List.", "Subprocessors", [("https://otherco.safebase.io/", "Trust")]))[1]["status"], "")
        self.assertIsNone(browser.fetch_restriction("", "https://www.wolfia.com/"))


class TestCertificateFacts(unittest.TestCase):
    def test_unopened_certificate_is_not_public(self):
        link = SITE + "/files/iso27001.pdf"
        got = [r for r in profile(page("/security", "Certificates.", links=[(link, "ISO 27001 certificate")]))[0] if r["type"] == "iso27001"]
        self.assertEqual([r["status"] for r in got], [a.UNREAD])

    def test_crawler_opens_linked_certificates(self):
        pages = {SITE: ("Fernmoor", "Welcome.", [(f"{SITE}/certifications-{n}", f"ISO {n}") for n in ("27001", "27017", "27018", "27701", "42001", "22301")])}
        for n in ("27001", "27017", "27018", "27701", "42001", "22301"):
            pages[f"{SITE}/certifications-{n}"] = (f"ISO {n}", "Certificate.", [(f"{SITE}/files/iso{n}.pdf", f"ISO {n} certificate")])
            pages[f"{SITE}/files/iso{n}.pdf"] = pdf(f"iso{n}.pdf", cert_text().replace("27001", n))
        _, asked = crawl_site(pages, max_pages=8)
        self.assertGreaterEqual(sum(u.endswith(".pdf") for u in asked), 5)

    def test_formats(self):
        cases = [
            ("Northgate Assurance, Inc. certifies that Fernmoor operates a system.\nThe scope and boundaries of the ISMS is as follows:\nHosting of the platform\n"
             "Certificate number: NG-55120\nIssue date: March 4, 2025\nExpiration Date: March 3, 2028", ("Northgate Assurance, Inc", "NG-55120", "2025-03-04", "2028-03-03")),
            ("Fernmoor Ltd, Leeds LS1 4AP\nassessed and approved by Northgate Certification Limited to the following standard\n"
             "The scope of the Management System applies to the following:-\nHosting of the platform\nCurrent certificate: 05/06/2025\nCertificate expiry: 04/06/2028\n"
             "Certificate number: 99887766", ("Northgate Certification Limited", "99887766", "2025-06-05", "2028-06-04")),
            ("For the following scope: Hosting of the platform\nCertificate No. AB 123456\nValid from 1-Feb-2025 until 31-Jan-2028\nFor and on behalf of Northgate:",
             ("Northgate", "AB 123456", "2025-02-01", "2028-01-31")),
        ]
        for text, want in cases:
            f = document_facts(text, "certificate")
            self.assertEqual((f["issuer"], f["identifier"], f["issued"], f["expires"]), want, text)
            self.assertIn("Hosting of the platform", f["scope"])

    def test_front_page_decides_date_order(self):
        f = document_facts("Fernmoor Ltd, Dublin, Ireland\nIssue date: 05/06/2025\nExpiry date: 04/06/2028\nAnnex\nBoston, USA", "certificate")
        self.assertEqual(f["expires"], "2028-06-04")

    def test_scan_without_text(self):
        doc = pdf("iso27001-certificate.pdf", "")
        doc.extracted_text = "Public PDF document: iso27001-certificate.pdf (1000 bytes, PDF 1.4)."
        got = [r for r in profile(doc)[0] if r["type"] == "iso27001"][0]
        self.assertEqual(got["status"], a.UNREAD)
        self.assertIn("scanned", got["summary"])


class TestCoverage(unittest.TestCase):
    DPA = ("This Data Processing Addendum forms part of the Terms. The Controller instructs the Processor. The Processor shall follow documented instructions, "
           "notify the Controller of any breach, assist with data subject requests, flow terms down to each sub-processor, allow audits and delete data. ") * 20

    def test_dpa_inside_terms(self):
        got = rows(page("/terms-of-service", "Terms.\nATTACHMENT 1 – DATA PROCESSING ADDENDUM\n" + self.DPA, "Terms of Service"))
        self.assertEqual(got["dpa"]["status"], a.PUBLIC)

    def test_dpa_link_in_menu_is_not_a_dpa(self):
        self.assertNotIn("dpa", rows(page("/legal", "Data Processing Addendum\nPrivacy\n" + FILLER * 4, "Legal")))

    def test_subprocessors_inside_privacy_policy(self):
        text = "4. Fernmoor's Processors & Sub-Processors\nThe following table lists them.\nProcessor\nPurpose\n" + "\n".join(f"Vendor{i} Ltd\nHosting" for i in range(6))
        self.assertIn("subprocessors", rows(page("/privacy", text, "Privacy Policy")))

    def test_template_table_ignored(self):
        text = "List of Authorised Subprocessors\n[available at [insert URL]]\nName\nLocation\nPurpose\n" + "e.g. Vendor Ltd\n" * 8
        self.assertNotIn("subprocessors", rows(page("/dpa", text, "Data Processing Agreement")))

    def test_listed_controls(self):
        got = rows(page("/security", "How we protect your data:\nEncryption at rest\nBusiness continuity planning\nIncident response"))
        self.assertTrue({"bcp_dr", "incident_response"} <= set(got))

    def test_policy_library_and_measures(self):
        self.assertEqual(crawl.classify(SITE + "/legal/policy-documents")[0], "legal")
        self.assertEqual(crawl.classify(SITE + "/policies-library")[0], "legal")
        self.assertEqual(crawl.classify(SITE + "/legal/technical-organisational-measures")[0], "security")

    def test_www_fallback_after_timeout(self):
        www = "https://www.fernmoor.example"
        docs, _ = crawl_site({SITE: TimeoutError(), www: ("Fernmoor", "Welcome.", [])}, sitemaps={www: [(94, www + "/privacy-policy")]})
        home = [d for d in docs if d.discovery_source == "homepage"]
        self.assertEqual([d.final_url for d in home], [www])
        self.assertTrue(any(d.requested_url == www + "/privacy-policy" for d in docs))

    def test_catch_all_subdomain_is_dropped(self):
        shell = FetchedDocument("https://trust.fernmoor.example", "https://app.fernmoor.example/trust/", 200, "js_shell", "Other")
        docs, _ = crawl_site({SITE: ("Fernmoor", "Welcome.", []), "https://trust.fernmoor.example": shell})
        self.assertFalse(any("app.fernmoor" in d.final_url for d in docs))

    def test_combined_page_names(self):
        self.assertIn("privacy_policy", rows(page("/privacy-policy", "How we use personal data.", title="Privacy Policy & Cookies")))
        self.assertNotIn("privacy_policy", rows(page("/cookie-policy", "How we use cookies.", title="Cookie Policy")))
        self.assertIn("security_policy", rows(page("/security-and-reliability", "How we protect data.", title="Security & Reliability")))

    def test_refusal_is_stated(self):
        home = FetchedDocument(SITE, SITE, 403, "blocked", "Other", discovery_source="homepage")
        reason = profile(home)[1]["unread"][0]["reason"]
        self.assertIn("refused access (HTTP 403)", reason)
        self.assertIn("No pages", reason)
