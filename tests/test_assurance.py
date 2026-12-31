"""Behaviour of document gathering, using invented suppliers."""

from datetime import date, timedelta
import gzip
import io
import json
import socket
import unittest
from unittest.mock import Mock, patch
import urllib.error

from supplier_triage import assurance as a, browser, catalogue, collector, crawl
from supplier_triage.evaluator import assurance_rubric, evaluate_all_checks, _grade_assurance
from supplier_triage.models import FetchedDocument, TriageRequest
from supplier_triage.rubric import load_rubric

SITE = "https://quillworks.example"
FILLER = "This page describes how the service is run and what customers can expect from the team. " * 12


def page(path, text, title="", **kw):
    url = path if path.startswith("http") else SITE + path
    body = f"{text}\n{FILLER}"
    return FetchedDocument(url, url, 200, "ok", "Trust & Security", title=title, extracted_text=body, char_count=len(body), **kw)


def pdf(name, text, **kw):
    url = f"{SITE}/files/{name}"
    return FetchedDocument(url, url, 200, "ok", "Trust & Security", title=name, extracted_text=text, char_count=len(text), is_pdf=True,
                           pdf_metadata={"extracted_text_chars": len(text)}, **kw)


def inventory(*docs):
    rows, centre = a.extract_assurance_profile(list(docs), vendor_name="Quillworks", vendor_url=SITE)
    return [r for r in rows if r["status"] in (a.PUBLIC, a.GATED, a.CLAIM)], centre


def kinds(*docs):
    return {r["type"]: r for r in reversed(inventory(*docs)[0])}


def checks(*docs):
    profile = a.extract_assurance_profile(list(docs), vendor_name="Quillworks", vendor_url=SITE)
    return {f.check_id: f for f in evaluate_all_checks(assurance_rubric(load_rubric()), list(docs), True, profile)}


def centre(documents, **extra):
    data = {"props": {"pageProps": {"documents": documents, **extra}}}
    html = (f"<html><head><title>Quillworks Trust Center</title></head><body><h1>Trust Center</h1><p>{FILLER}</p>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(data)}</script></body></html>')
    url = "https://trust.quillworks.example/"
    return collector.page_from_html(url, url, html, discovery_source="nav/footer")


TODAY = date.today()
CERT = (f"Certificate of Registration\nThis is to certify that the management system of Quillworks Ltd\n"
        f"complies with the requirements of ISO/IEC 27001:2022\n\nScope: Operation of the Quillworks hosted platform\n\n"
        f"Certificate number: QW-482913\nIssue date: {TODAY - timedelta(days=100)}\nExpiry date: {TODAY + timedelta(days=900)}\n"
        f"Issued by: Northgate Certification Ltd\n")


def make_pdf(lines):
    stream = ("BT /F1 11 Tf 40 800 Td 14 TL " + " ".join(f"({l}) Tj T*" for l in lines) + " ET").encode()
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream", b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offs = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
    return out + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)


class Resp:
    def __init__(self, url, ctype, body, enc=""):
        self.url, self.status, self.headers, self.bio = url, 200, {"Content-Type": ctype, "Content-Encoding": enc}, io.BytesIO(body)

    def geturl(self):
        return self.url

    def read(self, n=-1):
        return self.bio.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *x):
        return None


def site(routes):
    def opener(req, timeout=6.0, context=None):
        url = req.full_url
        hit = routes.get(url.rstrip("/"))
        if hit is None:
            raise urllib.error.HTTPError(url, 404, "Not Found", hdrs={}, fp=None)
        return Resp(url, *hit)
    return patch("urllib.request.urlopen", side_effect=opener)


class TestAttribution(unittest.TestCase):
    def test_other_companies_certificates_are_not_credited(self):
        for text in ("Our hosting provider is certified to ISO 27001 and SOC 2 Type II.",
                     "All data is stored in data centres that hold ISO 27001 certification.",
                     "We require our subprocessors to maintain ISO 27001 certification.",
                     "Nimbus computing environments are continuously audited, with certifications including ISO 27001.",
                     "Quillworks helps you achieve SOC 2 Type II compliance faster."):
            doc = page("/security", text, "Security")
            self.assertFalse({"iso27001", "soc2"} & set(kinds(doc)), text)
            self.assertNotIn(checks(doc)["C01"].status, ("GREEN", "AMBER"), text)

    def test_questions_and_negative_answers(self):
        doc = page("/security", "Are you ISO 27001 certified?\nNot yet.\nDo you carry out penetration testing?\nNo.", "Security")
        self.assertFalse({"iso27001", "pen_test"} & set(kinds(doc)))
        self.assertNotIn(checks(doc)["C01"].status, ("GREEN", "AMBER"))

    def test_denial_covers_a_list(self):
        doc = page("/security", "We do not hold SOC 2, ISO 27001 or PCI DSS certification.", "Security")
        self.assertFalse({"iso27001", "soc2", "pci_dss"} & set(kinds(doc)))

    def test_own_claim_is_a_claim_not_a_document(self):
        doc = page("/security", "We are ISO 27001 certified and we commission an independent penetration test every year.", "Security")
        k = kinds(doc)
        self.assertEqual(k["iso27001"]["status"], a.CLAIM)
        self.assertEqual(k["pen_test"]["status"], a.CLAIM)
        f = checks(doc)
        self.assertIn(f["C01"].status, ("GREEN", "AMBER"))
        self.assertEqual(f["C21"].status, "AMBER")
        self.assertEqual(f["C21"].source_urls, [doc.final_url])

    def test_product_features_and_stories_are_ignored(self):
        for text in ("You can configure data loss prevention rules for your workspace.",
                     "Our integration with your DLP tools keeps files safe.",
                     "How Brightfield used Quillworks to cut incident response time in half"):
            self.assertFalse({"dlp_controls", "incident_response"} & set(kinds(page("/security", text, "Security"))), text)

    def test_editorial_and_recruitment_pages_are_ignored(self):
        for path in ("/case-studies/brightfield", "/glossary/iso-27001", "/candidate-privacy-notice", "/tutorials/security"):
            doc = page(path, "We are ISO 27001 certified and we maintain an incident response plan.")
            self.assertEqual(inventory(doc)[0], [], path)
            self.assertEqual(checks(doc)["C01"].status, "ASK_VENDOR", path)

    def test_probe_does_not_verify_a_quoted_sentence(self):
        from supplier_triage.evaluator import _infer_provenance
        from types import SimpleNamespace
        web = page("/security", "All customer data is encrypted at rest using AES-256.")
        probe = page("/", "TLS 1.3 negotiated with a valid certificate.", discovery_source="tls_probe")
        f = SimpleNamespace(evidence_snippet="All customer data is encrypted at rest using AES-256.", check_id="C06", summary="x")
        self.assertEqual(_infer_provenance(f, [probe, web]), "Stated Policy")
        f.evidence_snippet = "TLS 1.3 negotiated with a valid certificate."
        self.assertEqual(_infer_provenance(f, [web, probe]), "Verified Primary")


class TestStates(unittest.TestCase):
    def test_empty_inventory(self):
        rows, c = a.extract_assurance_profile([])
        self.assertEqual({r["status"] for r in rows}, {a.ABSENT})
        self.assertEqual(c["access_request"], "")
        self.assertEqual(c["unread"], [])

    def test_unread_sources_are_reported(self):
        u = "https://trust.quillworks.example"
        shell = FetchedDocument(u, u, 200, "js_shell", "Trust & Security", discovery_source="nav/footer", platform_tag="Vanta Trust Centre")
        blocked = FetchedDocument(SITE + "/dpa", SITE + "/dpa", 403, "blocked", "Legal", discovery_source="nav/footer")
        scan = pdf("iso-27001.pdf", "", unread_reason="No text could be read from this PDF; it may be a scanned image.")
        rows, c = a.extract_assurance_profile([shell, blocked, scan], vendor_url=SITE)
        self.assertEqual(c["status"], a.UNREAD)
        self.assertEqual({x["url"] for x in c["unread"]}, {u, SITE + "/dpa", scan.final_url})
        self.assertEqual({r["status"] for r in rows} - {a.ABSENT}, {a.UNREAD})
        self.assertIn("could not be read", checks(shell)["C19"].summary)

    def test_access_comes_from_page_data(self):
        doc = centre([
            {"id": "1", "name": "SOC 2 Type II Report 2026", "isPrivate": True, "mimeType": "application/pdf"},
            {"id": "2", "name": "SOC 2 Type II Report 2025", "isPrivate": True, "mimeType": "application/pdf"},
            {"id": "3", "name": "ISO 42001 Certificate", "isPrivate": False, "mimeType": "application/pdf", "url": "https://trust.quillworks.example/d/3"},
            {"id": "4", "name": "Network Architecture Diagram", "accessLevel": "restricted", "mimeType": "application/pdf"},
        ])
        rows, c = inventory(doc)
        by = {r["title"]: r for r in rows}
        self.assertEqual(by["SOC 2 Type II Report 2026"]["status"], a.GATED)
        self.assertEqual(by["SOC 2 Type II Report 2025"]["status"], a.GATED)
        self.assertEqual((by["ISO 42001 Certificate"]["type"], by["ISO 42001 Certificate"]["status"]), ("iso42001", a.PUBLIC))
        self.assertEqual(by["Network Architecture Diagram"]["type"], "other")
        self.assertEqual(c["access_request"].count("Please provide"), 1)
        for t in ("SOC 2 Type II Report 2026", "Network Architecture Diagram"):
            self.assertIn(t, c["access_request"])
        self.assertEqual(checks(doc)["C01"].status, "AMBER")  # offered on request only

    def test_access_flags(self):
        self.assertEqual(catalogue.access_of({"isPublic": True}), "public")
        self.assertEqual(catalogue.access_of({"is_public": False}), "gated")
        self.assertEqual(catalogue.access_of({"visibility": "PRIVATE"}), "gated")
        self.assertEqual(catalogue.access_of({"name": "x"}), "")

    def test_rendered_cards(self):
        cards = "".join(f"<div><h3>{t}</h3><button>{b}</button></div>" for t, b in
                        (("SOC 2 Type II Report", "Request access"), ("Penetration Test Summary", "Request access")))
        url = "https://trust.quillworks.example/"
        doc = collector.page_from_html(url, url, f"<html><title>Trust Center</title><body><p>{FILLER}</p>{cards}</body></html>", rendered=True)
        self.assertEqual(kinds(doc)["soc2"]["status"], a.GATED)


class TestModel(unittest.TestCase):
    def test_vocabulary(self):
        for text, kind in [("ISO_27017_certificate.pdf", "iso27017"), ("ISO/IEC 27018", "iso27018"), ("iso-42001", "iso42001"),
                           ("Cybersecurity insurance", "cyber_insurance"), ("Subprocessors", "subprocessors"),
                           ("Information_Security_Policy.pdf", "security_policy"), ("SOC_2_Type_II", "soc2")]:
            self.assertIn(kind, a.kinds_in(a.loosen(text)), text)

    def test_policies_are_separate_rows(self):
        k = kinds(page("/privacy", "Privacy policy.", "Privacy Policy"), page("/dpa", "Data processing agreement.", "DPA"),
                  page("/subprocessors", "Our subprocessors.", "Subprocessors"), page("/security", "Security.", "Security"))
        for t in ("privacy_policy", "dpa", "subprocessors", "security_policy"):
            self.assertEqual(k[t]["status"], a.PUBLIC, t)


class TestPdf(unittest.TestCase):
    def test_certificate_facts(self):
        r = kinds(pdf("a1b2c3d4e5f6a7b8c9.pdf", CERT, link_title="ISO 27001 Certificate"))["iso27001"]
        self.assertEqual((r["status"], r["title"]), (a.PUBLIC, "ISO 27001 Certificate"))
        self.assertEqual((r["issuer"], r["identifier"]), ("Northgate Certification Ltd", "QW-482913"))
        self.assertEqual((r["issued"], r["expires"], r["freshness"]), (str(TODAY - timedelta(days=100)), str(TODAY + timedelta(days=900)), "current"))
        self.assertIn("hosted platform", r["scope"])
        self.assertEqual(checks(pdf("iso27001.pdf", CERT))["C01"].status, "GREEN")

    def test_unstated_facts_stay_empty(self):
        r = kinds(pdf("iso_27001.pdf", "Certificate. This is to certify that Quillworks meets ISO 27001."))["iso27001"]
        self.assertEqual([r[k] for k in ("issuer", "identifier", "issued", "expires", "scope")], [""] * 5)

    def test_one_pdf_is_one_document(self):
        rows, _ = inventory(pdf("DPA_and_Security_Measures.pdf", "Data Processing Agreement between Quillworks and Customer.\n" + FILLER))
        self.assertEqual(len([r for r in rows if r["status"] == a.PUBLIC]), 1)

    def test_gzip_pdf_read_without_poppler(self):
        raw = gzip.compress(make_pdf([l for l in CERT.splitlines() if l]))
        with site({SITE + "/c.pdf": ("application/pdf", raw, "gzip")}), patch.object(collector, "_extract_pdf_text_pdftotext", return_value=None):
            d = collector.fetch_url(SITE + "/c.pdf")
        self.assertTrue(d.is_pdf)
        self.assertIn("QW-482913", d.extracted_text)

    def test_signed_links_are_not_kept(self):
        signed = "https://bucket.s3.amazonaws.com/c.pdf?X-Amz-Signature=abc&X-Amz-Expires=60"
        self.assertEqual(crawl.stable_url(signed, SITE + "/c"), SITE + "/c")
        self.assertNotIn("Signature", a.row("soc2", "x", a.PUBLIC, signed)["url"])

    def test_freshness(self):
        for days, expected in [(-1, "expired"), (0, "expiring_soon"), (30, "expiring_soon"), (31, "current")]:
            self.assertEqual(a.freshness(None, TODAY + timedelta(days=days)), expected)
        self.assertEqual(a.freshness(None, None), "undated")
        self.assertEqual(a.freshness(TODAY, None), "unknown")
        self.assertEqual(a.freshness(TODAY - timedelta(days=366), None, annual=True), "expired")


class TestChecks(unittest.TestCase):
    def test_full_rubric(self):
        base = load_rubric()
        ext = assurance_rubric(base)
        self.assertEqual(ext, assurance_rubric(ext))
        f = checks()
        self.assertEqual(list(f), [f"C{n:02}" for n in range(1, 23)])
        self.assertEqual({f[c].status for c in ("C19", "C20", "C21", "C22")}, {"ASK_VENDOR"})

    def test_green_needs_specifics(self):
        def g(kind, text, status=a.CLAIM, **kw):
            return _grade_assurance(a.row(kind, "x", status, SITE, text, "Public PDF" if status == a.PUBLIC else "Vendor web page", **kw))[0]
        self.assertEqual(g("dlp_controls", "We monitor endpoints with DLP"), "AMBER")
        self.assertEqual(g("dlp_controls", "Our DLP blocks transfers over email and endpoints"), "GREEN")
        self.assertEqual(g("incident_response", "Our incident response plan includes tabletop exercises and breach notification"), "GREEN")
        self.assertEqual(g("cyber_insurance", "We hold £5 million of cyber insurance"), "AMBER")
        self.assertEqual(g("cyber_insurance", "Limit £5,000,000", a.PUBLIC, issuer="Northgate", freshness="current"), "GREEN")
        self.assertEqual(g("cyber_insurance", "Limit £5,000,000", a.PUBLIC, issuer="Northgate", freshness="expired"), "RED")
        self.assertEqual(g("pen_test", "Independent test of the API", a.PUBLIC, issued=str(TODAY), freshness="current"), "GREEN")


class TestCrawl(unittest.TestCase):
    def score(self, path, **kw):
        return crawl.classify(SITE + path, **kw)[1]

    def test_core_pages_outrank_noise(self):
        for good in ("/trust", "/legal", "/legal/dpa", "/privacy", "/subprocessors", "/security"):
            for bad in ("/videos/security-privacy-compliance", "/glossary/security", "/legal/archive/privacy", "/de/privacy", "/candidate-privacy-notice"):
                self.assertGreater(self.score(good), self.score(bad), (good, bad))

    def test_duplicates_collapse(self):
        self.assertEqual(crawl.canonical(SITE + "/security/"), crawl.canonical("https://www.quillworks.example/security?utm_source=x#top"))

    def test_core_slots_reserved(self):
        c = {f"c{i}": (120, "certificate", f"{SITE}/c{i}.pdf", "s") for i in range(6)}
        c["p"] = (70, "privacy", SITE + "/privacy", "s")
        self.assertEqual(crawl.select(c, 3)[0][0], "p")

    def test_live_crawl_prefers_core_pages(self):
        noise = "".join(f"<a href='/videos/security-privacy-trust-{i}'>Security privacy trust compliance</a>" for i in range(20))
        core = "".join(f"<a href='/{p}'>{p}</a>" for p in ("privacy", "dpa", "subprocessors", "security"))
        routes = {SITE: ("text/html", f"<html><title>Quillworks</title><body><p>{FILLER}</p>{noise}<footer>{core}</footer></body></html>".encode())}
        for p in ("privacy", "dpa", "subprocessors", "security"):
            routes[f"{SITE}/{p}"] = ("text/html", f"<html><title>{p}</title><body><h1>{p}</h1><p>{FILLER}</p></body></html>".encode())
        with site(routes):
            docs, _ = collector.collect_vendor_evidence(TriageRequest(vendor_name="Quillworks", vendor_url=SITE), max_pages=6, timeout=3, time_budget=8,
                                                        include_nvd=False, include_tls=False)
        got = {d.final_url.rstrip("/") for d in docs if d.outcome == "ok"}
        self.assertTrue(set(routes) <= got, got)


class TestBrowser(unittest.TestCase):
    def test_private_addresses_refused(self):
        for host in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "localhost"):
            with self.assertRaises(PermissionError):
                browser.public_address(host, 443)
        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("192.168.1.9", 443))]), self.assertRaises(PermissionError):
            browser.public_address("rebind.quillworks.example", 443)

    def test_proxy_refuses_private_tunnel(self):
        client = Mock(spec=socket.socket)
        client.recv.return_value = b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n"
        proxy = Mock(resolve=Mock(wraps=browser.public_address), refused=0)
        with patch("socket.create_connection", side_effect=AssertionError("unexpected upstream connection")), \
                patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS lookup")):
            browser._Tunnel(client, ("127.0.0.1", 12345), proxy)
        proxy.resolve.assert_called_once_with("127.0.0.1", 443)
        self.assertEqual(proxy.refused, 1)
        client.sendall.assert_called_once()
        self.assertEqual(client.sendall.call_args.args[0].split(b"\r\n", 1)[0], b"HTTP/1.1 403 Forbidden")

    def test_worker_auth_and_cap(self):
        self.assertTrue(browser.authorised("Bearer s3cret", "s3cret"))
        self.assertFalse(browser.authorised("Bearer nope", "s3cret"))
        self.assertFalse(browser.authorised("Bearer ", ""))
        with patch.object(collector, "ssrf_block_reason", return_value=None), patch.object(browser, "robots_allows", return_value=True), \
                patch.object(browser, "_render_local", return_value={}) as r:
            browser.render(SITE, 60)
        self.assertLessEqual(r.call_args[0][1], 8)

    def test_restricted_platforms_and_robots(self):
        self.assertIsNotNone(browser.platform_restriction("Vanta Trust Centre", SITE))
        self.assertIsNone(browser.platform_restriction("", SITE))
        with patch.object(collector, "_fetch_raw_text", return_value=(200, "User-agent: *\nDisallow: /")):
            self.assertFalse(browser.robots_allows(SITE + "/trust"))

    def _crawl(self, head):
        shell = f"<html><head><title>Trust Center</title>{head}<script src='/a.js'></script><script src='/b.js'></script></head><body><div id='root'></div><!--{'x' * 800}--></body></html>"
        routes = {SITE: ("text/html", f"<html><title>Quillworks</title><body><p>{FILLER}</p><a href='https://trust.quillworks.example'>Trust Center</a></body></html>".encode()),
                  "https://trust.quillworks.example": ("text/html", shell.encode())}
        full = f"<html><title>Trust Center</title><body><p>We are ISO 27001 certified.</p><p>{FILLER}</p></body></html>"
        with site(routes), patch.object(browser, "available", return_value=True), \
                patch.object(browser, "render", side_effect=lambda u, c: {"html": full, "url": u}) as r:
            docs, _ = collector.collect_vendor_evidence(TriageRequest(vendor_name="Quillworks", vendor_url=SITE), max_pages=5, timeout=3, time_budget=10,
                                                        include_nvd=False, include_tls=False)
        return docs, r

    def test_any_shell_is_rendered(self):
        docs, r = self._crawl("")
        self.assertTrue(r.called)
        self.assertIn("iso27001", kinds(*docs))

    def test_restricted_shell_is_not_rendered(self):
        docs, r = self._crawl("<link rel='preload' href='https://assets.vanta.com/x.js'>")
        self.assertFalse(r.called)
        c = inventory(*docs)[1]
        self.assertEqual(c["status"], a.UNREAD)
        self.assertTrue(c["unread"][0]["terms_url"])

    def test_forbidden_platform_is_not_read_by_plain_fetch(self):
        data = {"props": {"pageProps": {"documents": [{"id": str(i), "name": "SOC 2 Type II Report", "isPrivate": True, "mimeType": "application/pdf"} for i in range(3)]}}}
        body = (f"<title>Quillworks Trust Center</title><body><p>We are ISO 27001 certified.</p><p>{FILLER}</p>"
                f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(data)}</script></body></html>')
        u = "https://trust.quillworks.example/"
        for asset in ("https://cdn.safebase.io/_next/a.js", "https://cdn.drata.com/a.js", "https://assets.vanta.com/a.js"):
            doc = collector.page_from_html(u, u, f"<html><head><script src='{asset}'></script></head>{body}", discovery_source="subdomain_probe")
            self.assertEqual((doc.extracted_text, doc.catalogue, doc.discovered_links), ("", {}, []))
            rows, c = inventory(doc)
            self.assertEqual(rows, [])
            self.assertEqual(c["status"], a.UNREAD)
            self.assertTrue(c["unread"][0]["terms_url"])
        with patch("urllib.request.urlopen") as opened:
            doc = collector.fetch_url("https://app.safebase.io/quillworks")
        self.assertFalse(opened.called)
        self.assertTrue(doc.terms_url)
        # A supplier's own page that only mentions a platform is still read.
        own = collector.page_from_html(SITE + "/security", SITE + "/security", f"<html><p>See our Drata trust center.</p>{body}")
        self.assertEqual(own.outcome, "ok")
        self.assertIsNone(browser.fetch_restriction("", "https://www.vanta.com/"))


class TestAgreement(unittest.TestCase):
    def test_verb_align_and_tls_expiry_do_not_verify(self):
        claim = page("/security", "We are SOC 2 Type II certified and we align our controls with good practice.")
        self.assertEqual(checks(claim)["C01"].status, "AMBER")
        text = "TLS 1.3; certificate issued by an authority, valid until Jan 28 2027 GMT."
        probe = FetchedDocument(claim.final_url, claim.final_url, 200, "ok", "Trust & Security", extracted_text=text, char_count=len(text), discovery_source="tls_probe")
        self.assertEqual(checks(claim, probe)["C01"].status, "AMBER")

    def test_check_does_not_credit_what_rows_lack(self):
        doc = page("/research/notes", "An internal reviewer forwards a pentest finding to the team.")
        self.assertNotIn("pen_test", kinds(doc))
        self.assertEqual(checks(doc)["C01"].status, "ASK_VENDOR")
