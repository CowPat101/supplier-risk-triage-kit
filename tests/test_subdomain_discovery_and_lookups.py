"""Regression tests for direct subdomain discovery, wildcard/SSRF/barred-platform guards,
partial DNS honesty, quiet optional-lookup notes, and red-box scope.

Uses invented domains (.example / .test) and mocked HTTP/DNS only.
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest
import urllib.parse
import urllib.request
from unittest.mock import patch

from supplier_triage import assurance, browser, cli, collector, discovery, engine
from supplier_triage.models import FetchedDocument, TriageRequest
from supplier_triage.renderer import render_html, render_markdown


WEB_INDEX = Path(__file__).resolve().parents[1] / "src" / "supplier_triage" / "web" / "index.html"
SITE = "https://bramble-cloud.example"
BODY = (
    "Bramble Cloud provides workspace software with encryption in transit and at rest, "
    "documented privacy controls, and customer access management. "
) * 10


def _ok_doc(
    url: str,
    title: str = "Bramble Cloud",
    text: str = BODY,
    source: str = "homepage",
    category: str = "Trust & Security",
    links: list[tuple[str, str, bool]] | None = None,
) -> FetchedDocument:
    return FetchedDocument(
        requested_url=url,
        final_url=url,
        http_status=200,
        outcome="ok",
        category=category,
        content_type="text/html",
        title=title,
        extracted_text=text,
        char_count=len(text),
        fetched_at_london="2026-12-29 12:00 GMT",
        discovery_source=source,
        discovered_links=links or [],
    )


def _doh_json(answers: list[dict], status: int = 0) -> bytes:
    return json.dumps({"Status": status, "Answer": answers}).encode("utf-8")


def _doh_host(url: str) -> str:
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    return (qs.get("name", [""])[0]).lower()


def _doh_type(url: str) -> str:
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    return (qs.get("type", [""])[0]).upper()


def _run_ui_js(payloads: dict[str, dict]) -> dict[str, dict]:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node binary not available for JS execution check")
    html_src = WEB_INDEX.read_text(encoding="utf-8")
    js_code = re.search(r"<script>([\s\S]*?)</script>", html_src).group(1)

    harness = r"""
const fs = require("fs");
const vm = require("vm");
const input = JSON.parse(fs.readFileSync(0, "utf8"));

function makeEl(id) {
  const classes = new Set();
  const attrs = {};
  const listeners = {};
  return {
    id, value: "", innerHTML: "", textContent: "", disabled: false, dataset: {}, style: {},
    classList: {
      add: (...cs) => cs.forEach((c) => classes.add(c)),
      remove: (...cs) => cs.forEach((c) => classes.delete(c)),
      toggle: (c, force) => {
        if (force === undefined) { if (classes.has(c)) classes.delete(c); else classes.add(c); }
        else if (force) classes.add(c); else classes.delete(c);
      },
      contains: (c) => classes.has(c),
    },
    setAttribute: (k, v) => { attrs[k] = String(v); },
    getAttribute: (k) => (k in attrs ? attrs[k] : null),
    addEventListener: (ev, fn) => { listeners[ev] = listeners[ev] || []; listeners[ev].push(fn); },
    querySelector: () => ({ textContent: "Copy all", dataset: {} }),
    closest: () => null,
    _emit: async (ev, e) => { for (const fn of (listeners[ev] || [])) await fn(e); },
  };
}

const ids = [
  "mode","triage-form","vendor","ai-applicable","sensitive-data","autonomous-writes",
  "run-btn","loading","loading-text","error","brief","verdict","rag","ask","qcount",
  "qsplit","copyq","qlist","qempty","assurance","acount","tc-slot","adoc-body",
  "intel","checks","filters","rows","unread"
];
const elements = Object.fromEntries(ids.map((id) => [id, makeEl(id)]));
elements["ai-applicable"].setAttribute("aria-checked", "true");
elements["sensitive-data"].setAttribute("aria-checked", "false");
elements["autonomous-writes"].setAttribute("aria-checked", "false");
elements["vendor"].value = "bramble-cloud.example";

let currentPayload = null;
const sandbox = {
  URL, console, setTimeout: () => 0,
  location: { href: "http://localhost:8080/" },
  navigator: { clipboard: { writeText: async () => {} } },
  document: {
    body: { dataset: { mode: "light" }, appendChild: () => {} },
    getElementById: (id) => elements[id],
    querySelectorAll: () => [],
    createElement: () => ({ style: {}, setAttribute: () => {}, select: () => {}, remove: () => {} }),
  },
  fetch: async () => ({ ok: true, status: 200, json: async () => currentPayload }),
};
vm.runInNewContext(input.js_code, sandbox);

(async () => {
  const out = {};
  for (const [name, payload] of Object.entries(input.payloads)) {
    currentPayload = payload;
    await elements["triage-form"]._emit("submit", { preventDefault: () => {} });
    out[name] = {
      unread_hidden: elements["unread"].classList.contains("hidden"),
      unread_html: elements["unread"].innerHTML,
      intel_html: elements["intel"].innerHTML,
    };
  }
  process.stdout.write(JSON.stringify(out));
})();
"""
    proc = subprocess.run(
        [node, "-e", harness],
        input=json.dumps({"js_code": js_code, "payloads": payloads}),
        text=True,
        capture_output=True,
        check=False,
        timeout=15,
    )
    if proc.returncode != 0:
        raise AssertionError(f"Node harness failed: {proc.stderr}")
    return json.loads(proc.stdout)


class TestDirectSubdomainDiscovery(unittest.TestCase):
    def setUp(self) -> None:
        collector._CNAME_CACHE.clear()

    def tearDown(self) -> None:
        collector._CNAME_CACHE.clear()

    def test_finds_resolving_public_subdomains_and_never_contacts_ct_registers(self) -> None:
        calls: list[str] = []
        records = {
            "trust.kestrel-ops.test": [{"type": 1, "data": "93.184.216.34"}],
            "status.kestrel-ops.test": [
                {"type": 5, "data": "abc123.stspg-customer.com."},
                {"type": 1, "data": "93.184.216.35"},
            ],
            "trust-center.kestrel-ops.test": [{"type": 1, "data": "93.184.216.36"}],
        }

        def fake_get(url: str, **kwargs):
            calls.append(url)
            host = _doh_host(url)
            if host in records:
                return 200, _doh_json(records[host], status=0), url
            return 200, _doh_json([], status=3), url

        status_box: dict = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_get):
            hosts = discovery.discover_subdomains("kestrel-ops.test", timeout=3.0, status_out=status_box)

        self.assertIn("trust.kestrel-ops.test", hosts)
        self.assertIn("status.kestrel-ops.test", hosts)
        self.assertIn("trust-center.kestrel-ops.test", hosts)
        self.assertEqual(status_box["status"], "ok")
        self.assertEqual(status_box["source"], "dns")
        self.assertFalse(status_box["wildcard"])
        # Confirm no certificate-register host was ever contacted
        for called_url in calls:
            self.assertNotIn("certspotter", called_url.lower())
            self.assertNotIn("crt.sh", called_url.lower())
            self.assertIn("cloudflare-dns.com", called_url.lower())

    def test_none_found_reports_checked_none_honestly(self) -> None:
        def fake_nxdomain(url: str, **kwargs):
            return 200, _doh_json([], status=3), url

        status_box: dict = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_nxdomain):
            hosts = discovery.discover_subdomains("quiet-vendor.test", timeout=3.0, status_out=status_box)

        self.assertEqual(hosts, [])
        self.assertEqual(status_box["status"], "none")
        self.assertEqual(status_box["source"], "dns")
        self.assertFalse(status_box["wildcard"])

    def test_wildcard_dns_suppresses_catchall_but_keeps_distinct_subdomains(self) -> None:
        wildcard_ans = [{"type": 1, "data": "93.184.216.10"}, {"type": 1, "data": "93.184.216.11"}]
        distinct_status = [
            {"type": 5, "data": "xyz.stspg-customer.com."},
            {"type": 1, "data": "93.184.216.99"},
        ]
        # Use genuinely public routable IPs (not RFC 5737 TEST-NET which is_private=True)
        distinct_dev = [{"type": 1, "data": "93.184.216.120"}]

        def fake_wildcard_doh(url: str, **kwargs):
            host = _doh_host(url)
            if host == "status.heather-wc.test":
                return 200, _doh_json(distinct_status, status=0), url
            if host == "developer.heather-wc.test":
                return 200, _doh_json(distinct_dev, status=0), url
            # Every other label including random canaries resolves to the wildcard IPs
            return 200, _doh_json(wildcard_ans, status=0), url

        status_box: dict = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_wildcard_doh):
            hosts = discovery.discover_subdomains("heather-wc.test", timeout=3.0, status_out=status_box)

        self.assertTrue(status_box["wildcard"])
        self.assertEqual(status_box["status"], "ok")
        self.assertEqual(set(hosts), {"status.heather-wc.test", "developer.heather-wc.test"})
        self.assertNotIn("trust.heather-wc.test", hosts)
        self.assertNotIn("privacy.heather-wc.test", hosts)

    def test_wildcard_dns_with_no_distinct_subdomains_returns_empty_checked_none(self) -> None:
        wildcard_ans = [{"type": 1, "data": "93.184.216.40"}]

        def fake_pure_wildcard(url: str, **kwargs):
            return 200, _doh_json(wildcard_ans, status=0), url

        status_box: dict = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_pure_wildcard):
            hosts = discovery.discover_subdomains("pure-wc.test", timeout=3.0, status_out=status_box)

        self.assertEqual(hosts, [])
        self.assertTrue(status_box["wildcard"])
        self.assertEqual(status_box["status"], "none")

    def test_dns_failure_reports_unavailable_honestly(self) -> None:
        def fake_down(url: str, **kwargs):
            return 503, b"", url

        status_box: dict = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_down):
            hosts = discovery.discover_subdomains("dns-down.test", timeout=3.0, status_out=status_box)

        self.assertEqual(hosts, [])
        self.assertEqual(status_box["status"], "unavailable")
        self.assertEqual(status_box["source"], "")

    def test_private_and_metadata_ip_targets_are_refused(self) -> None:
        records = {
            "trust.ssrf-vendor.test": [{"type": 1, "data": "127.0.0.1"}],
            "security.ssrf-vendor.test": [{"type": 1, "data": "10.0.0.5"}],
            "status.ssrf-vendor.test": [{"type": 1, "data": "169.254.169.254"}],
            "portal.ssrf-vendor.test": [{"type": 5, "data": "metadata.google.internal."}],
            "docs.ssrf-vendor.test": [{"type": 1, "data": "93.184.216.50"}],
        }

        def fake_ssrf_doh(url: str, **kwargs):
            host = _doh_host(url)
            if host in records:
                return 200, _doh_json(records[host], status=0), url
            return 200, _doh_json([], status=3), url

        status_box: dict = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_ssrf_doh):
            hosts = discovery.discover_subdomains("ssrf-vendor.test", timeout=3.0, status_out=status_box)

        self.assertEqual(hosts, ["docs.ssrf-vendor.test"])
        self.assertNotIn("trust.ssrf-vendor.test", hosts)
        self.assertNotIn("security.ssrf-vendor.test", hosts)
        self.assertNotIn("status.ssrf-vendor.test", hosts)
        self.assertNotIn("portal.ssrf-vendor.test", hosts)

    def test_barred_platform_via_cname_is_flagged_and_not_opened(self) -> None:
        # Even a non-trust label like portal. pointing to SafeBase/Vanta via CNAME must be withheld without HTTP fetch
        records = {
            "portal.rowan-saas.test": [
                {"type": 5, "data": "rowan.portals.safebase.io."},
                {"type": 1, "data": "104.18.4.130"},
            ],
        }

        def fake_barred_doh(url: str, **kwargs):
            host = _doh_host(url)
            if host in records:
                return 200, _doh_json(records[host], status=0), url
            return 200, _doh_json([], status=3), url

        status_box: dict = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_barred_doh):
            hosts = discovery.discover_subdomains("rowan-saas.test", timeout=3.0, status_out=status_box)

        self.assertEqual(hosts, ["portal.rowan-saas.test"])
        self.assertEqual(status_box["barred_cnames"], {"portal.rowan-saas.test": "safebase"})

        # Populating _CNAME_CACHE (as collector does) causes fetch_url to withhold without opening the socket
        collector._CNAME_CACHE.update(status_box["barred_cnames"])
        with patch.object(collector, "ssrf_block_reason", return_value=None), \
                patch.object(collector, "_open_public_url") as opened:
            doc = collector.fetch_url("https://portal.rowan-saas.test", 2.0, None, "subdomain_discovery")

        opened.assert_not_called()
        self.assertEqual(doc.platform_tag, "SafeBase Trust Centre")
        self.assertTrue(doc.terms_url)
        _, tc = assurance.extract_assurance_profile([doc], vendor_name="Rowan", vendor_url="https://rowan-saas.test")
        self.assertEqual(tc["platform"], "SafeBase")
        self.assertEqual(tc["status"], assurance.UNREAD)

    def test_barred_platform_via_redirect_is_stopped_and_flagged(self) -> None:
        handler = collector._PublicOnlyRedirectHandler()
        req = urllib.request.Request("https://trust-center.rowan-saas.test")
        with self.assertRaises(collector._BarredRedirect):
            handler.redirect_request(req, None, 302, "Found", {}, "https://rowan.vanta.com/")

    def test_partial_dns_posture_failure_never_reports_checked_no_records(self) -> None:
        # 3 queries succeed with empty answers, 1 query fails with HTTP 503 -> must be "unavailable", NOT "none"
        def fake_partial_doh(url: str, **kwargs):
            if _doh_type(url) == "CAA":
                return 503, b"", url
            return 200, _doh_json([], status=0), url

        status_box: dict[str, str] = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_partial_doh):
            posture, doc = discovery.inspect_dns_posture("partial-dns.test", timeout=2.0, status_out=status_box)

        self.assertEqual(posture, {})
        self.assertIsNone(doc)
        self.assertEqual(status_box["status"], "unavailable")

    def test_partial_dns_posture_servfail_never_reports_checked_no_records(self) -> None:
        # DNS RCODE 2 (SERVFAIL) on one record and empty NOERROR on the others -> must be "unavailable"
        def fake_servfail_doh(url: str, **kwargs):
            if _doh_host(url).startswith("_dmarc."):
                return 200, _doh_json([], status=2), url
            return 200, _doh_json([], status=0), url

        status_box: dict[str, str] = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_servfail_doh):
            posture, doc = discovery.inspect_dns_posture("servfail-dns.test", timeout=2.0, status_out=status_box)

        self.assertEqual(posture, {})
        self.assertIsNone(doc)
        self.assertEqual(status_box["status"], "unavailable")


class TestOptionalLookupsAndRedBox(unittest.TestCase):
    def setUp(self) -> None:
        collector._CNAME_CACHE.clear()

    def tearDown(self) -> None:
        collector._CNAME_CACHE.clear()

    def _run_mocked_triage(
        self,
        *,
        sub_fn,
        dns_fn=None,
        nvd_fn=None,
        tls_fn=None,
        pages: dict[str, FetchedDocument] | None = None,
        sitemap_fn=None,
        intel_fn=None,
        time_budget: float = 12.0,
        include_tls: bool = False,
    ):
        privacy_url = f"{SITE}/privacy"
        default_pages = {
            SITE: _ok_doc(SITE, "Bramble Cloud", links=[(privacy_url, "Privacy Policy", True)]),
            privacy_url: _ok_doc(
                privacy_url,
                "Privacy Policy",
                "Bramble Cloud Privacy Policy. We protect personal data under UK GDPR and retain data only as needed. " * 8,
                source="nav/footer",
                category="Privacy & DPA",
            ),
        }
        page_map = pages if pages is not None else default_pages

        def fake_fetch(url: str, timeout: float = 6.0, ssl_context=None, discovery_source: str = ""):
            key = url.rstrip("/")
            if key in page_map:
                doc = page_map[key]
                return FetchedDocument(
                    requested_url=url,
                    final_url=doc.final_url,
                    http_status=doc.http_status,
                    outcome=doc.outcome,
                    category=doc.category,
                    content_type=doc.content_type,
                    title=doc.title,
                    extracted_text=doc.extracted_text,
                    char_count=doc.char_count,
                    note=doc.note,
                    fetched_at_london=doc.fetched_at_london,
                    platform_tag=doc.platform_tag,
                    discovery_source=discovery_source,
                    discovered_links=list(doc.discovered_links),
                    unread_reason=doc.unread_reason,
                    terms_url=doc.terms_url,
                )
            return FetchedDocument(url, url, 404, "http_error", "Trust & Security", discovery_source=discovery_source)

        dns_side = dns_fn or (lambda *a, **k: ({"domain": "bramble-cloud.example", "dmarc_policy": "reject", "spf_policy": "hardfail (-all)", "caa_present": True}, None))
        nvd_side = nvd_fn or (lambda *a, **k: _ok_doc("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Bramble", "NVD", "0 matches", "nvd_api"))
        tls_side = tls_fn or (lambda *a, **k: ({}, None))
        sm_side = sitemap_fn or (lambda *a, **k: [])
        intel_side = intel_fn or (lambda *a, **k: {"score_mode": "unscored_by_default", "checked_at": "2026-12-29T12:00:00Z", "signals": []})

        with patch.object(collector, "fetch_url", side_effect=fake_fetch), \
                patch.object(collector, "discover_sitemap_urls", side_effect=sm_side), \
                patch.object(collector, "inspect_tls_posture", side_effect=tls_side), \
                patch.object(collector, "fetch_nvd_cves", side_effect=nvd_side), \
                patch.object(discovery, "inspect_dns_posture", side_effect=dns_side), \
                patch.object(discovery, "discover_subdomains", side_effect=sub_fn), \
                patch.object(browser, "available", return_value=False), \
                patch.object(engine, "collect_intelligence", side_effect=intel_side):
            return engine.run_triage(
                SITE,
                vendor_name="Bramble Cloud",
                timeout=3.0,
                time_budget=time_budget,
                include_nvd=True,
                include_tls=include_tls,
                include_deep=True,
                include_intelligence=True,
            )

    def test_combines_direct_dns_and_tls_san_and_requires_distinct_page(self) -> None:
        trust_url = "https://trust-center.bramble-cloud.example"
        san_url = "https://privacy.bramble-cloud.example"
        clone_url = "https://portal.bramble-cloud.example"

        def sub_ok(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "ok", "source": "dns", "wildcard": False, "barred_cnames": {}})
            return ["trust-center.bramble-cloud.example", "portal.bramble-cloud.example"]

        def tls_with_san(*a, **k):
            return (
                {
                    "host": "bramble-cloud.example",
                    "tls_version": "TLSv1.3",
                    "san_names": ["bramble-cloud.example", "privacy.bramble-cloud.example", "staging.bramble-cloud.example"],
                },
                None,
            )

        result = self._run_mocked_triage(
            sub_fn=sub_ok,
            tls_fn=tls_with_san,
            include_tls=True,
            pages={
                SITE: _ok_doc(SITE, "Bramble Cloud"),
                trust_url: _ok_doc(trust_url, "Bramble Trust Centre", "Bramble Cloud holds ISO 27001 certification. " * 10),
                san_url: _ok_doc(san_url, "Privacy Policy", "Bramble Cloud Privacy Policy under UK GDPR. " * 10, category="Privacy & DPA"),
                # Exact duplicate of homepage must NOT be accepted as evidence
                clone_url: _ok_doc(clone_url, "Bramble Cloud", BODY),
            },
        )
        self.assertIn("trust-center.bramble-cloud.example", result.discovered_subdomains)
        self.assertIn("privacy.bramble-cloud.example", result.discovered_subdomains)
        self.assertIn("DNS", result.subdomain_source)
        self.assertIn("TLS certificate", result.subdomain_source)
        self.assertEqual(result.lookup_status["subdomains"]["status"], "ok")
        self.assertEqual(result.trust_centre.get("skipped", []), [])

        urls_in_docs = {d.final_url for d in result.documents}
        self.assertIn(trust_url, urls_in_docs)
        self.assertIn(san_url, urls_in_docs)
        self.assertNotIn(clone_url, urls_in_docs)

    def test_zero_match_subdomain_discovery_distinguished_from_unavailable(self) -> None:
        def sub_none(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "none", "source": "dns", "wildcard": False, "barred_cnames": {}})
            return []

        result = self._run_mocked_triage(sub_fn=sub_none)
        self.assertEqual(result.discovered_subdomains, [])
        self.assertEqual(result.subdomain_source, "DNS")
        self.assertEqual(result.lookup_status["subdomains"]["status"], "none")
        self.assertEqual(result.trust_centre.get("skipped", []), [])

        md = render_markdown(result)
        html_out = render_html(result)
        self.assertIn("Checked via DNS; none found.", md)
        self.assertIn("Checked via DNS; none found.", html_out)
        self.assertNotIn("Certificate register", md)
        self.assertNotIn("Certificate transparency", md)
        self.assertNotIn("Could not read", md)
        self.assertNotIn("Skipped in this run", md)

    def test_failed_subdomain_dns_nvd_and_intel_never_show_red_box_but_report_quietly(self) -> None:
        def sub_fail(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "unavailable", "source": "", "wildcard": False, "barred_cnames": {}})
            return []

        def failing_dns(*a, **k):
            raise TimeoutError("dns timed out")

        def failing_nvd(*a, **k):
            raise TimeoutError("nvd timed out")

        def failing_intel(*a, **k):
            raise RuntimeError("intel down")

        result = self._run_mocked_triage(
            sub_fn=sub_fail,
            dns_fn=failing_dns,
            nvd_fn=failing_nvd,
            intel_fn=failing_intel,
        )

        self.assertEqual(result.trust_centre.get("skipped", []), [])
        self.assertEqual(result.trust_centre.get("unread", []), [])
        self.assertEqual(result.lookup_status["subdomains"]["status"], "unavailable")
        self.assertEqual(result.lookup_status["dns"]["status"], "unavailable")
        self.assertEqual(result.lookup_status["nvd"]["status"], "unavailable")
        self.assertEqual(result.lookup_status["intelligence"]["status"], "unavailable")

        md = render_markdown(result)
        html_out = render_html(result)
        for out in (md, html_out):
            self.assertNotIn("Could not read", out)
            self.assertNotIn("Skipped in this run", out)
            self.assertNotIn("Certificate register", out)
            self.assertIn("Subdomain DNS lookup unavailable, not checked.", out)
            self.assertIn("DNS posture lookup unavailable, not checked.", out)
            self.assertIn("NVD CVE lookup unavailable, not checked.", out)
            self.assertIn("Threat intelligence unavailable, not checked.", out)

        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(cli, "run_triage", return_value=result), \
                contextlib.redirect_stdout(buf):
            rc = cli.main(["triage", SITE, "--output-dir", tmp, "--format", "md"])
        self.assertEqual(rc, 0)
        cli_out = buf.getvalue()
        self.assertNotIn("Skipped:", cli_out)
        self.assertIn("Subdomain discovery: Subdomain DNS lookup unavailable, not checked", cli_out)
        self.assertIn("DNS posture lookup unavailable, not checked", cli_out)
        self.assertIn("NVD CVE lookup unavailable, not checked", cli_out)

    def test_real_unreadable_site_or_skipped_sitemap_still_shows_red_box(self) -> None:
        blocked_home = FetchedDocument(
            requested_url=SITE,
            final_url=SITE,
            http_status=403,
            outcome="blocked",
            category="Trust & Security",
            title="Access Denied",
            note="HTTP 403 (Forbidden); access blocked or rate-limited.",
            fetched_at_london="2026-12-29 12:00 GMT",
            discovery_source="homepage",
        )

        def sub_fail(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "unavailable", "source": "", "wildcard": False, "barred_cnames": {}})
            return []

        def broken_sitemap(*a, **k):
            raise TimeoutError("sitemap timed out")

        result = self._run_mocked_triage(
            sub_fn=sub_fail,
            pages={SITE: blocked_home},
            sitemap_fn=broken_sitemap,
        )
        self.assertIn("Sitemap discovery", result.trust_centre.get("skipped", []))
        self.assertTrue(result.trust_centre.get("unread"))

        md = render_markdown(result)
        html_out = render_html(result)
        for out in (md, html_out):
            self.assertIn("Could not read", out)
            self.assertIn("Sitemap discovery", out)
            self.assertNotIn("Certificate transparency", out)

    def test_dns_doh_200_empty_records_is_checked_none_not_unavailable(self) -> None:
        def fake_doh_ok_empty(url: str, **kwargs):
            return 200, _doh_json([], status=0), url

        def sub_none(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "none", "source": "dns", "wildcard": False, "barred_cnames": {}})
            return []

        with patch.object(discovery, "_http_get_bytes", side_effect=fake_doh_ok_empty):
            result = self._run_mocked_triage(
                sub_fn=sub_none,
                dns_fn=discovery.inspect_dns_posture,
            )

        self.assertEqual(result.dns_posture, {})
        self.assertEqual(result.lookup_status["dns"]["status"], "none")
        self.assertEqual(result.trust_centre.get("skipped", []), [])
        md = render_markdown(result)
        self.assertIn("Checked via DNS-over-HTTPS; no TXT, DMARC, CAA or MX records published.", md)
        self.assertNotIn("DNS posture lookup unavailable", md)

    def test_enrichment_unavailable_only_when_actually_skipped_and_linked_docs_stays_in_red_box(self) -> None:
        def sub_none(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "none", "source": "dns", "wildcard": False, "barred_cnames": {}})
            return []

        ok_res = self._run_mocked_triage(sub_fn=sub_none, time_budget=12.0)
        self.assertNotIn("enrichment", ok_res.lookup_status)
        self.assertEqual(ok_res.trust_centre.get("skipped", []), [])

        sub_site = "https://app.bramble-cloud.example"

        def slow_home(url: str, timeout: float = 6.0, ssl_context=None, discovery_source: str = ""):
            if url.rstrip("/") == sub_site:
                time.sleep(2.2)
                return _ok_doc(sub_site, "Bramble Cloud", links=[(f"{sub_site}/privacy", "Privacy Policy", True)])
            return FetchedDocument(url, url, 404, "http_error", "Trust & Security", discovery_source=discovery_source)

        with patch.object(collector, "fetch_url", side_effect=slow_home), \
                patch.object(collector, "discover_sitemap_urls", return_value=[]), \
                patch.object(collector, "inspect_tls_posture", return_value=({}, None)), \
                patch.object(discovery, "inspect_dns_posture", return_value=({"domain": "bramble-cloud.example"}, None)), \
                patch.object(discovery, "discover_subdomains", side_effect=sub_none), \
                patch.object(browser, "available", return_value=False):
            signals: dict = {}
            collector.collect_vendor_evidence(
                TriageRequest(vendor_name="Bramble Cloud", vendor_url=sub_site),
                max_pages=10,
                timeout=3.0,
                time_budget=3.0,
                include_nvd=False,
                include_tls=False,
                include_deep=True,
                signals_out=signals,
            )

        self.assertEqual(signals["lookup_status"].get("enrichment", {}).get("status"), "unavailable")
        self.assertNotIn("Registry and enrichment lookups", signals["skipped_stages"])
        self.assertIn("Page crawl", signals["skipped_stages"])

    def test_full_triage_pipeline_never_contacts_certspotter_or_crtsh(self) -> None:
        contacted_urls: list[str] = []

        def fake_get(url: str, **kwargs):
            contacted_urls.append(url)
            return 200, _doh_json([], status=3), url

        def fake_fetch(u: str, timeout: float = 6.0, ssl_context=None, discovery_source: str = ""):
            if u.rstrip("/") == SITE:
                return _ok_doc(u, "Bramble Cloud", source=discovery_source)
            return FetchedDocument(u, u, 404, "http_error", "Trust & Security", discovery_source=discovery_source)

        with patch.object(discovery, "_http_get_bytes", side_effect=fake_get), \
                patch.object(collector, "fetch_url", side_effect=fake_fetch), \
                patch.object(collector, "discover_sitemap_urls", return_value=[]), \
                patch.object(collector, "inspect_tls_posture", return_value=({}, None)), \
                patch.object(collector, "fetch_nvd_cves", return_value=_ok_doc("https://services.nvd.nist.gov/rest/json/cves/2.0", "NVD", "0", "nvd_api")), \
                patch.object(browser, "available", return_value=False), \
                patch.object(engine, "collect_intelligence", return_value={"score_mode": "unscored_by_default", "signals": []}):
            result = engine.run_triage(
                SITE,
                vendor_name="Bramble Cloud",
                timeout=3.0,
                time_budget=10.0,
                include_nvd=True,
                include_tls=False,
                include_deep=True,
                include_intelligence=True,
            )

        self.assertTrue(contacted_urls)
        for u in contacted_urls:
            self.assertNotIn("certspotter", u.lower())
            self.assertNotIn("crt.sh", u.lower())
        self.assertEqual(result.lookup_status["subdomains"]["status"], "none")
        self.assertEqual(result.trust_centre.get("skipped", []), [])

    def test_web_ui_js_renders_quiet_subdomain_states_and_keeps_red_box_for_unread_pages(self) -> None:
        def sub_down(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "unavailable", "source": "", "wildcard": False, "barred_cnames": {}})
            return []

        def sub_none(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "none", "source": "dns", "wildcard": False, "barred_cnames": {}})
            return []

        def sub_found(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "ok", "source": "dns", "wildcard": False, "barred_cnames": {}})
            return ["trust.bramble-cloud.example", "status.bramble-cloud.example"]

        res_down = self._run_mocked_triage(sub_fn=sub_down)
        res_none = self._run_mocked_triage(sub_fn=sub_none)
        res_found = self._run_mocked_triage(sub_fn=sub_found)
        blocked = self._run_mocked_triage(
            sub_fn=sub_none,
            pages={
                SITE: FetchedDocument(
                    requested_url=SITE,
                    final_url=SITE,
                    http_status=403,
                    outcome="blocked",
                    category="Trust & Security",
                    title="Blocked",
                    note="HTTP 403 (Forbidden); access blocked or rate-limited.",
                    fetched_at_london="2026-12-29 12:00 GMT",
                    discovery_source="homepage",
                )
            },
        )

        def wrap(res):
            return {"run_id": "t1", "benchmark_slug": None, "result": res.to_dict(include_preview=True), "check_questions": {}, "exports": {}}

        rendered = _run_ui_js({
            "down": wrap(res_down),
            "none": wrap(res_none),
            "found": wrap(res_found),
            "blocked": wrap(blocked),
        })

        # Subdomain DNS unavailable -> red box hidden, quiet honest note in Intelligence panel, no CT claims
        self.assertTrue(rendered["down"]["unread_hidden"])
        self.assertEqual(rendered["down"]["unread_html"], "")
        self.assertIn("Subdomain DNS lookup unavailable, not checked.", rendered["down"]["intel_html"])
        self.assertNotIn("Certificate register", rendered["down"]["intel_html"])
        self.assertIsNone(re.search(r"<details|<summary|aria-expanded", rendered["down"]["intel_html"], re.I))

        # Checked, zero matches
        self.assertTrue(rendered["none"]["unread_hidden"])
        self.assertIn("Subdomain discovery: checked via DNS; none found.", rendered["none"]["intel_html"])

        # Checked, matches found
        self.assertTrue(rendered["found"]["unread_hidden"])
        self.assertIn("Subdomain discovery (DNS): checked, 2 subdomain(s) found", rendered["found"]["intel_html"])
        self.assertIn("trust.bramble-cloud.example", rendered["found"]["intel_html"])

        # Unreadable site -> red box IS visible with Could not read
        self.assertFalse(rendered["blocked"]["unread_hidden"])
        self.assertIn("Could not read", rendered["blocked"]["unread_html"])

        # Phone layout order intact & zero accordions in Web UI
        html_src = WEB_INDEX.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"<details|<summary|aria-expanded", html_src, re.I))
        phone_orders = {
            sec: int(re.search(rf"#{sec}\{{order:(\d+)\}}", html_src).group(1))
            for sec in ("verdict", "unread", "assurance", "ask", "rag", "checks", "intel")
        }
        self.assertEqual(phone_orders, {"verdict": 0, "unread": 1, "assurance": 2, "ask": 3, "rag": 4, "checks": 5, "intel": 6})
        self.assertGreater(phone_orders["intel"], phone_orders["assurance"])


if __name__ == "__main__":
    unittest.main()
