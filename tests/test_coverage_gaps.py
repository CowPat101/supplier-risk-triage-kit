"""Hosting certificates, help centres, barred centres, embedded sections and request wording. Invented suppliers only."""

import unittest
import urllib.request
from unittest.mock import patch

from supplier_triage import assurance as a, attribution, browser, collector, crawl, discovery
from supplier_triage.evaluator import assurance_rubric, evaluate_all_checks
from supplier_triage.models import FetchedDocument, TriageRequest
from supplier_triage.rubric import load_rubric

SITE = "https://quillmere.example"
FILLER = "This page describes how the service is run and what customers can expect from the team. " * 16
DPA_BODY = ("The Customer is the controller and Quillmere is the processor. The processor shall act only on documented instructions. "
            "Sub-processors may be engaged. Data subjects' rights are respected. A personal data breach is notified promptly. "
            "Data is deleted or returned at the end. Audits are permitted. ") * 16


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
    return a.extract_assurance_profile(list(docs), vendor_name="Quillmere", vendor_url=SITE)


def rows(*docs):
    return {r["type"]: r for r in reversed(profile(*docs)[0]) if r["status"] in (a.PUBLIC, a.GATED, a.CLAIM)}


def c01(*docs):
    return {f.check_id: f for f in evaluate_all_checks(assurance_rubric(load_rubric()), list(docs), True, profile(*docs))}["C01"]


def crawl_site(pages, sitemaps=None, deep=False):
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
        title, text, links = hit
        return page(url, text, title, links, discovery_source=discovery_source)

    with patch.object(collector, "fetch_url", side_effect=fetch), \
            patch.object(collector, "discover_sitemap_urls", side_effect=lambda url, *x, **k: (sitemaps or {}).get(url.rstrip("/"), [])), \
            patch.object(discovery, "inspect_dns_posture", return_value=({}, None)), \
            patch.object(discovery, "discover_ct_subdomains", return_value=([], "")), \
            patch.object(browser, "available", return_value=False):
        docs, _ = collector.collect_vendor_evidence(TriageRequest(vendor_name="Quillmere", vendor_url=SITE), max_pages=16, timeout=2,
                                                    time_budget=14, include_nvd=False, include_tls=False, include_deep=deep)
    return docs, asked


class TestHostingCertificates(unittest.TestCase):
    def test_hosting_is_not_the_supplier(self):
        doc = page("/security", "All Quillmere hosting is ISO 27001 accredited, and Quillmere maintains a register of risks.")
        self.assertNotIn("iso27001", rows(doc))
        self.assertNotEqual(c01(doc).status, "GREEN")
        self.assertIn("iso27001", rows(page("/security", "Quillmere is ISO 27001 accredited.")))

    def test_named_host_learned_from_the_page(self):
        doc = page("/trust", "Since 2019, Brackenfold Compute is also certified with ISO 27018 for cloud privacy.\n"
                             "All of our servers are hosted by Brackenfold Compute. Quillmere is certified to ISO 27001.", "Trust")
        got = rows(doc)
        self.assertNotIn("iso27018", got)
        self.assertIn("iso27001", got)

    def test_data_centres_run_by_a_provider(self):
        doc = page("/security", "Our Data Centres are SOC 2 Certified\nThat is why our data centre provider is SOC 2 certified.\n"
                                "SOC 2 is a stringent auditing procedure used by many firms.\nA SOC 2 report verifies that a company has effective controls.")
        self.assertNotIn("soc2", rows(doc))

    def test_example_among_alternatives(self):
        text = ("Evidence may take the form of (i) a self-audit, (ii) certificates on information security (e. g. ISO 27001), "
                "(iii) approved codes of conduct, or (iv) other appropriate certificates.")
        self.assertEqual(len(attribution.sentences(text)), 1)
        self.assertNotIn("iso27001", rows(page("/dpa", text, "Data Processing Agreement")))

    def test_controls_of_vendors_and_insurance_cover(self):
        got = rows(page("/security", "Quillmere maintains a vendor risk programme to assess vendors' security posture, including operations, resilience, data loss prevention and access.\n"
                                     "Quillmere maintains insurance relevant to cybersecurity and business continuity."))
        self.assertNotIn("dlp_controls", got)
        self.assertNotIn("bcp_dr", got)


class TestHelpCentres(unittest.TestCase):
    WIKI = "https://help.quillmere.example/wiki/spaces/KB/pages/123456/"

    def test_wiki_pages_are_documents(self):
        self.assertEqual(crawl.classify(self.WIKI + "Security+Statement")[0], "security")
        self.assertEqual(crawl.classify(SITE + "/wiki/security")[1], 0)
        moved = page(self.WIKI + "Privacy+Data+Protection+Policy", "How we use personal data.", "Knowledge base")
        moved.requested_url = SITE + "/legal/privacypolicy"
        got = rows(moved, page(self.WIKI + "Security+Statement", "We are ISO 27001 certified.", "Knowledge base"))
        self.assertEqual(got["privacy_policy"]["title"], "Privacy Data Protection Policy")
        self.assertEqual(got["security_policy"]["title"], "Security Statement")
        self.assertIn("iso27001", got)

    def test_crawler_follows_wiki_links(self):
        url = self.WIKI + "Security+Statement"
        docs, asked = crawl_site({SITE: ("Quillmere", "Welcome.", [(url, "Security Statement")]), url: ("Knowledge base", "We are ISO 27001 certified.", [])})
        self.assertIn(url, asked)

    def test_help_centre_sitemap(self):
        url = "https://help.quillmere.example/article/7xk2m9q4pz-quillmere-privacy-and-security-information"
        _, asked = crawl_site({SITE: ("Quillmere", "Welcome.", [("https://help.quillmere.example/", "Help")])},
                              {"https://help.quillmere.example": [(30, url), (40, "https://help.quillmere.example/article/how-to-configure-security")]}, deep=True)
        self.assertIn(url, asked)
        self.assertNotIn("https://help.quillmere.example/article/how-to-configure-security", asked)

    def test_empty_result_explains_itself(self):
        _, tc = profile(page("/", "Welcome.", "Quillmere", [("https://support.quillmere.example/", "Help")], discovery_source="homepage"))
        self.assertEqual(len(tc["unread"]), 1)
        self.assertIn("support.quillmere.example", tc["unread"][0]["reason"])
        self.assertEqual(profile(page("/privacy", "Privacy.", "Privacy Policy"))[1]["unread"], [])


class TestBarredCentres(unittest.TestCase):
    def setUp(self):
        collector._CNAME_CACHE.clear()

    def test_dns_alias_is_flagged_without_opening(self):
        with patch.object(discovery, "_query_doh", return_value=["quillmere.portals.safebase.io.", "192.0.2.1"]), \
                patch.object(collector, "ssrf_block_reason", return_value=None), patch.object(collector, "_open_public_url") as opened:
            doc = collector.fetch_url("https://trust.quillmere.example", 2, None, "subdomain_probe")
        opened.assert_not_called()
        _, tc = profile(doc)
        self.assertEqual((tc["platform"], tc["status"]), ("SafeBase", a.UNREAD))

    def test_other_aliases_are_left_alone(self):
        with patch.object(discovery, "_query_doh", return_value=["edge.cdn.example."]):
            self.assertEqual(collector.cname_platform("trust.quillmere.example"), "")

    def test_redirect_into_a_barred_platform_stops(self):
        handler = collector._PublicOnlyRedirectHandler()
        req = urllib.request.Request("https://trust.quillmere.example")
        with self.assertRaises(collector._BarredRedirect):
            handler.redirect_request(req, None, 302, "Found", {}, "https://quillmere.safebase.us/")


class TestEmbeddedSections(unittest.TestCase):
    def test_regional_terms(self):
        us, row = SITE + "/customer-terms-us/tos", SITE + "/customer-terms-row/tos"
        self.assertEqual(crawl.terms_variant(row), "customer terms")
        pages = {SITE: ("Quillmere", "Welcome.", [(SITE + "/customer-terms", "Customer Terms")]),
                 SITE + "/customer-terms": ("Customer Terms", "Choose a region.", []),
                 us: ("Terms", "Terms.", []),
                 row: ("Terms", "Data Protection Addendum (DPA)\nThis Data Protection Addendum applies.\n" + DPA_BODY +
                       "\nQuillmere uses the following sub-processors: Oakline, Brackenfold, Tallowmere, Wrenfield", [])}
        docs, asked = crawl_site(pages, {SITE: [(43, us), (43, row), (36, SITE + "/customer-terms-row")]})
        self.assertIn(us, asked)
        self.assertIn(row, asked)
        self.assertNotIn(SITE + "/customer-terms-row", asked)
        got = rows(*docs)
        self.assertIn("dpa", got)
        self.assertIn("subprocessors", got)

    def test_mislabelled_terms_link(self):
        self.assertEqual(crawl.classify(SITE + "/terms-conditions", "Privacy Policy")[0], "terms")

    def test_processing_clause_in_terms(self):
        got = rows(page("/terms", "9. Data processing clause by Quillmere\n" + DPA_BODY + "\n10. Liability\nNone.", "Terms"))
        self.assertEqual(got["dpa"]["status"], a.PUBLIC)
        self.assertNotIn("dpa", rows(page("/terms", "9. Data processing\nWe process data under our separate agreement.\n10. Liability\n" + DPA_BODY, "Terms")))

    def test_categories_are_not_a_list(self):
        self.assertFalse(a._sub_inline("We use the following sub-processors: hosting providers, email tools, analytics software"))

    def test_image_only_list_is_unread(self):
        html = "<html><title>Data Processing Addendum</title><body><p>We engage sub-processors as described in Appendix II.</p><h2>Appendix II</h2><img src='/l.png'><h2>Appendix III</h2><p>" + FILLER + "</p></body></html>"
        doc = collector.page_from_html(SITE + "/dpa", SITE + "/dpa", html)
        got, tc = profile(doc)
        self.assertEqual(next(r for r in got if r["type"] == "subprocessors")["status"], a.UNREAD)

    def test_handling_agreement_needs_dpa_text(self):
        self.assertIn("dpa", rows(pdf("quillmere-data-handling-agreement.pdf", "Data Handling Agreement\n" + DPA_BODY)))
        self.assertNotIn("dpa", rows(page("/data-handling-agreement", "How we handle parcels.", "Data Handling Agreement")))

    def test_owned_controls(self):
        got = rows(page("/security", "Quillmere's business continuity plan provides guidance for recovering systems after a disruption.\n"
                                     "Incident Response. Quillmere's security staff will promptly respond to discovered security incidents."))
        self.assertIn("bcp_dr", got)
        self.assertIn("incident_response", got)

    def test_overview_and_reporting_pages(self):
        text = "Quillmere is ISO 27001 certified. We encrypt data at rest, keep daily backups and monitor access."
        self.assertEqual(rows(page("/trust", text, "Trust"))["security_policy"]["status"], a.PUBLIC)
        self.assertEqual(rows(page("/business-data-security", text, "Keep work safe"))["security_policy"]["status"], a.PUBLIC)
        self.assertNotIn("security_policy", rows(page("/supply-chain-security", text, "Supply chain")))
        self.assertNotIn("security_policy", rows(page("/features/business-data-security", text, "Data security features")))
        self.assertIn("vuln_disclosure", rows(page("/security-reporting", "Report a security flaw to us.", "Security reporting")))

    def test_address_written_in_a_pdf(self):
        doc = pdf("dpa.pdf", f"Subprocessors are found at: {SITE}/subprocessors/.")
        self.assertEqual(collector.text_links(doc), [(SITE + "/subprocessors/", "", False)])


class TestRequestWording(unittest.TestCase):
    def test_certificates_and_reports(self):
        for text, kind in (("Access to documentation, including our SOC 2 report (available through NDA).", "soc2"),
                           ("How can our IT team get Quillmere's SOC 2 report?\nQuillmere undergoes a SOC 2 audit every year. Email sales@quillmere.example for the latest report.", "soc2"),
                           ("We are ISO 27001 certified. Contact us for a copy of the certificate.", "iso27001"),
                           ("These are shared under NDA through our account team:\nThe ISO 27001 certificate\nThe penetration test report", "pen_test"),
                           ("Cyber Insurance\nQuillmere maintains insurance for its operations. Current policy documentation is available upon request.", "cyber_insurance"),
                           ("Quillmere will provide an independent SOC 2 Type II annually upon execution of NDA.", "soc2")):
            self.assertEqual(rows(page("/security", text))[kind]["status"], a.GATED, text)

    def test_dpa_by_contact(self):
        for text in ("If you would like to request a DPA, please email us at privacy@quillmere.example.",
                     "For the conclusion of a data processing agreement under Art. 28 GDPR please contact privacy@quillmere.example.",
                     "Our terms provide for a data processing agreement. To enter into such an agreement, please contact us."):
            self.assertEqual(rows(page("/privacy", text, "Privacy Policy"))["dpa"]["status"], a.GATED, text)
        self.assertNotIn("dpa", rows(page("/privacy", "If you have questions about our DPA, please contact us.", "Privacy Policy")))


class TestCentresAndTitles(unittest.TestCase):
    def test_platform_app_link_does_not_replace_a_read_centre(self):
        own = page("https://trust.quillmere.example", "Quillmere is ISO 27001 certified.", "Trust Center")
        for href in ("https://app.vanta.com/oakline.example/trust/abc/subprocessors", "https://app.vanta.com/login", "https://app.vanta.com/quillmere.example/trust/abc"):
            other = FetchedDocument(href, href, 200, "js_shell", "Trust & Security", platform_tag="Vanta Trust Centre", discovery_source="page_link")
            _, tc = profile(own, other)
            self.assertEqual((tc["url"], tc["status"]), ("https://trust.quillmere.example", "read"), href)

    def test_another_companys_profile_is_ignored(self):
        href = "https://app.vanta.com/oakline.example/trust/abc"
        other = FetchedDocument(href, href, None, "blocked", "Trust & Security", platform_tag="Vanta Trust Centre", discovery_source="page_link", terms_url="x")
        self.assertEqual(profile(other)[1]["url"], "")

    def test_raw_url_is_not_a_title(self):
        href = "https://bugcrowd.com/quillmere"
        got = rows(page("/security", "Report issues.", links=[(href, href)]))
        self.assertEqual(got["vuln_disclosure"]["title"], "Vulnerability disclosure")
