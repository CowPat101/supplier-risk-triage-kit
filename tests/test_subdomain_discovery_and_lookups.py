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

from supplier_triage import assurance, browser, cli, collector, crawl, discovery, engine, intelligence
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

    def test_barred_platform_via_redirect_to_cname_alias_is_stopped_and_withheld(self) -> None:
        # Redirect onto a custom subdomain whose CNAME points to a barred trust-centre platform must be withheld
        collector._CNAME_CACHE["trust-alias.rowan-saas.test"] = "safebase"
        handler = collector._PublicOnlyRedirectHandler()
        req = urllib.request.Request("https://rowan-saas.test/security")
        with self.assertRaises(collector._BarredRedirect) as ctx:
            handler.redirect_request(req, None, 302, "Found", {}, "https://trust-alias.rowan-saas.test/")
        self.assertEqual(ctx.exception.platform, "safebase")

        with patch.object(collector, "ssrf_block_reason", return_value=None), \
                patch.object(collector, "_open_public_url", side_effect=collector._BarredRedirect("https://trust-alias.rowan-saas.test/", "safebase")):
            doc = collector.fetch_url("https://rowan-saas.test/security", 2.0, None, "nav/footer")
        self.assertEqual(doc.platform_tag, "SafeBase Trust Centre")
        self.assertEqual(doc.requested_url, "https://rowan-saas.test/security")
        self.assertTrue(doc.terms_url)

    def test_wildcard_cname_rotating_ips_suppressed_and_single_canary_failure_unavailable(self) -> None:
        # (a) Wildcard canaries share a CNAME across rotating CDN IPs: candidates with that same wildcard CNAME
        #     and a 3rd pool IP must still be suppressed, while a distinct host is kept.
        canary_ips = iter(["93.184.216.10", "93.184.216.11"])

        def fake_rotating_wc(url: str, **kwargs):
            host = _doh_host(url)
            if host.startswith("srtk-wc-"):
                return 200, _doh_json([
                    {"type": 5, "data": "edge-catchall.cdn-provider.test."},
                    {"type": 1, "data": next(canary_ips, "93.184.216.12")},
                ], status=0), url
            if host == "status.rotate-wc.test":
                return 200, _doh_json([
                    {"type": 5, "data": "status.stspg-customer.com."},
                    {"type": 1, "data": "93.184.216.99"},
                ], status=0), url
            # Catch-all candidate sharing the wildcard CNAME with a 3rd rotating IP
            return 200, _doh_json([
                {"type": 5, "data": "edge-catchall.cdn-provider.test."},
                {"type": 1, "data": "93.184.216.13"},
            ], status=0), url

        status_box: dict = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_rotating_wc):
            hosts = discovery.discover_subdomains("rotate-wc.test", timeout=3.0, status_out=status_box)
        self.assertTrue(status_box["wildcard"])
        self.assertEqual(hosts, ["status.rotate-wc.test"])

        # (b) If one of the two wildcard canaries fails, do not silently disable rotation detection
        canary_calls = 0

        def fake_one_canary_fails(url: str, **kwargs):
            nonlocal canary_calls
            host = _doh_host(url)
            if host.startswith("srtk-wc-"):
                canary_calls += 1
                if canary_calls == 1:
                    return 200, _doh_json([], status=3), url
                return 503, b"", url
            return 200, _doh_json([], status=3), url

        status_box2: dict = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_one_canary_fails):
            hosts2 = discovery.discover_subdomains("flaky-canary.test", timeout=3.0, status_out=status_box2)
        self.assertEqual(hosts2, [])
        self.assertEqual(status_box2["status"], "unavailable")

    def test_partial_dns_posture_empty_failure_never_reports_checked_no_records(self) -> None:
        # Both HTTP 503 and DNS SERVFAIL (RCODE 2) on one query while others are empty must be "unavailable"
        for label, fail_fn in (
            ("http503", lambda url: (503, b"", url) if _doh_type(url) == "CAA" else (200, _doh_json([], status=0), url)),
            ("servfail", lambda url: (200, _doh_json([], status=2), url) if _doh_host(url).startswith("_dmarc.") else (200, _doh_json([], status=0), url)),
        ):
            with self.subTest(case=label):
                status_box: dict[str, str] = {}
                with patch.object(discovery, "_http_get_bytes", side_effect=lambda url, **kw: fail_fn(url)):
                    posture, doc = discovery.inspect_dns_posture("partial-dns.test", timeout=2.0, status_out=status_box)
                self.assertEqual(posture, {})
                self.assertIsNone(doc)
                self.assertEqual(status_box["status"], "unavailable")

    def test_mixed_partial_dns_posture_never_fabricates_missing_dmarc_or_caa(self) -> None:
        # MX + TXT succeed while _dmarc (SERVFAIL) and CAA (503) fail -> report unavailable, never missing/No/alert
        def fake_mixed_doh(url: str, **kwargs):
            host = _doh_host(url)
            rr = _doh_type(url)
            if host.startswith("_dmarc."):
                return 200, _doh_json([], status=2), url
            if rr == "CAA":
                return 503, b"", url
            if rr == "MX":
                return 200, _doh_json([{"type": 15, "data": "10 mail.birch-app.test."}], status=0), url
            if rr == "TXT":
                return 200, _doh_json([{"type": 16, "data": '"google-site-verification=abc"'}], status=0), url
            return 200, _doh_json([], status=0), url

        status_box: dict[str, str] = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_mixed_doh):
            posture, doc = discovery.inspect_dns_posture("birch-app.test", timeout=2.0, status_out=status_box)

        self.assertEqual(status_box["status"], "partial")
        self.assertTrue(posture["partial"])
        self.assertEqual(posture["dmarc_policy"], "unavailable")
        self.assertFalse(posture["dmarc_checked"])
        self.assertFalse(posture["caa_checked"])
        self.assertIsNotNone(doc)
        self.assertIn("DMARC policy: unavailable", doc.extracted_text)
        self.assertIn("CAA record: unavailable", doc.extracted_text)
        self.assertNotIn("DMARC: missing", doc.note)
        self.assertNotIn("CAA: No", doc.note)

        # intelligence._check_email_security must also not fabricate missing DMARC or raise "alert"
        def fake_intel_doh(name: str, rrtype: str, timeout: float, **kwargs):
            if name.startswith("_dmarc."):
                return {"Status": 2}, f"https://cloudflare-dns.com/dns-query?name={name}&type={rrtype}"
            if rrtype == "MX":
                return {"Status": 0, "Answer": [{"data": "10 mail.birch-app.test."}]}, "https://cloudflare-dns.com/dns-query"
            if rrtype == "TXT" and name == "birch-app.test":
                return {"Status": 0, "Answer": []}, "https://cloudflare-dns.com/dns-query"
            return {"Status": 0, "Answer": []}, "https://cloudflare-dns.com/dns-query"

        with patch.object(intelligence, "_doh_query_json", side_effect=fake_intel_doh):
            sig = intelligence._check_email_security("birch-app.test", posture, timeout=2.0)
        self.assertEqual(sig["details"]["dmarc_policy"], "unavailable")
        self.assertNotEqual(sig["status"], "alert")
        self.assertIn("DMARC unavailable", sig["summary"])

    def test_newly_added_subdomains_get_crawl_priority_and_barred_cnames_survive_limit(self) -> None:
        for host, expected_role in (
            ("trust-center.kestrel-ops.test", "trust"),
            ("trust-centre.kestrel-ops.test", "trust"),
            ("assurance.kestrel-ops.test", "trust"),
            ("dpa.kestrel-ops.test", "dpa"),
            ("subprocessors.kestrel-ops.test", "subprocessors"),
        ):
            role, score = crawl.classify(f"https://{host}")
            self.assertEqual(role, expected_role, msg=host)
            self.assertGreaterEqual(score, 90, msg=host)

        # Even when 9 normal subdomains exist plus a barred CNAME on portal., barred_cnames keeps portal.
        records = {
            f"{lbl}.big-vendor.test": [{"type": 1, "data": f"93.184.216.{20 + i}"}]
            for i, lbl in enumerate(("trust", "security", "compliance", "privacy", "legal", "status", "docs", "help", "support"))
        }
        records["portal.big-vendor.test"] = [
            {"type": 5, "data": "big.portals.safebase.io."},
            {"type": 1, "data": "104.18.4.130"},
        ]

        def fake_many_doh(url: str, **kwargs):
            h = _doh_host(url)
            if h in records:
                return 200, _doh_json(records[h], status=0), url
            return 200, _doh_json([], status=3), url

        status_box: dict = {}
        with patch.object(discovery, "_http_get_bytes", side_effect=fake_many_doh):
            hosts = discovery.discover_subdomains("big-vendor.test", timeout=3.0, limit=8, status_out=status_box)
        self.assertIn("portal.big-vendor.test", hosts)
        self.assertEqual(status_box["barred_cnames"], {"portal.big-vendor.test": "safebase"})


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

    def test_combines_direct_dns_and_tls_san_ignores_wildcards_and_unverified_links(self) -> None:
        trust_url = "https://trust-center.bramble-cloud.example"
        san_url = "https://privacy.bramble-cloud.example"
        clone_url = "https://portal.bramble-cloud.example"
        broken_link_url = "https://compliance.bramble-cloud.example/dead"

        def sub_ok(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "ok", "source": "dns", "wildcard": False, "barred_cnames": {}})
            return ["trust-center.bramble-cloud.example", "portal.bramble-cloud.example"]

        def tls_with_san(*a, **k):
            return (
                {
                    "host": "bramble-cloud.example",
                    "tls_version": "TLSv1.3",
                    "san_names": [
                        "bramble-cloud.example",
                        "*.trust.bramble-cloud.example",
                        "privacy.bramble-cloud.example",
                        "staging.bramble-cloud.example",
                    ],
                },
                None,
            )

        result = self._run_mocked_triage(
            sub_fn=sub_ok,
            tls_fn=tls_with_san,
            include_tls=True,
            pages={
                SITE: _ok_doc(SITE, "Bramble Cloud", links=[(broken_link_url, "Compliance", True)]),
                trust_url: _ok_doc(trust_url, "Bramble Trust Centre", "Bramble Cloud holds ISO 27001 certification. " * 10),
                san_url: _ok_doc(san_url, "Privacy Policy", "Bramble Cloud Privacy Policy under UK GDPR. " * 10, category="Privacy & DPA"),
                # Exact duplicate of homepage must NOT be accepted as evidence
                clone_url: _ok_doc(clone_url, "Bramble Cloud", BODY),
            },
        )
        self.assertIn("trust-center.bramble-cloud.example", result.discovered_subdomains)
        self.assertIn("privacy.bramble-cloud.example", result.discovered_subdomains)
        # Wildcard SAN and unverified 404 linked host must NOT appear in discovered_subdomains
        self.assertNotIn("trust.bramble-cloud.example", result.discovered_subdomains)
        self.assertNotIn("compliance.bramble-cloud.example", result.discovered_subdomains)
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

    def test_wave3_enrichment_exception_records_quiet_unavailable_note(self) -> None:
        status_url = "https://status.bramble-cloud.example"

        def sub_ok(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "ok", "source": "dns", "wildcard": False, "barred_cnames": {}})
            return ["status.bramble-cloud.example"]

        with patch.object(discovery, "probe_statuspage_api", side_effect=RuntimeError("statuspage timeout")):
            result = self._run_mocked_triage(
                sub_fn=sub_ok,
                pages={
                    SITE: _ok_doc(SITE, "Bramble Cloud", links=[(status_url, "Status", True)]),
                    status_url: _ok_doc(status_url, "Bramble Status", "All systems operational across UK regions. " * 8),
                },
            )

        self.assertEqual(result.lookup_status.get("enrichment", {}).get("status"), "unavailable")
        self.assertEqual(result.trust_centre.get("skipped", []), [])
        md = render_markdown(result)
        self.assertIn("unavailable, not checked", md)
        self.assertNotIn("Skipped in this run", md)

    def test_mixed_partial_dns_rendered_in_markdown_and_html_without_false_missing(self) -> None:
        def partial_dns(domain: str, timeout: float = 2.5, ssl_ctx=None, status_out=None):
            if status_out is not None:
                status_out["status"] = "partial"
            posture = discovery.parse_dns_posture(
                domain,
                txt_records=['"v=spf1 -all"'],
                dmarc_records=[],
                caa_records=[],
                mx_records=["10 mail.bramble-cloud.example."],
                txt_checked=True,
                dmarc_checked=False,
                caa_checked=False,
                mx_checked=True,
            )
            return posture, None

        def sub_none(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            if status_out is not None:
                status_out.update({"status": "none", "source": "dns", "wildcard": False, "barred_cnames": {}})
            return []

        result = self._run_mocked_triage(sub_fn=sub_none, dns_fn=partial_dns)
        self.assertEqual(result.lookup_status["dns"]["status"], "unavailable")
        self.assertEqual(result.trust_centre.get("skipped", []), [])
        for out in (render_markdown(result), render_html(result)):
            self.assertIn("DMARC: unavailable", out)
            self.assertIn("CAA: unavailable", out)
            self.assertNotIn("DMARC: missing", out)
            self.assertNotIn("CAA: No", out)

    def test_timeout_race_cannot_overwrite_unavailable_lookup_status(self) -> None:
        # Even if a slow worker mutates status_out after the collector timed out on it, lookup_status stays unavailable
        def slow_sub(domain: str, timeout: float = 3.5, ssl_ctx=None, status_out=None, **kw):
            time.sleep(0.35)
            if status_out is not None:
                status_out.update({"status": "none", "source": "dns", "wildcard": False, "barred_cnames": {}})
            return []

        def slow_dns(domain: str, timeout: float = 2.5, ssl_ctx=None, status_out=None):
            time.sleep(0.35)
            if status_out is not None:
                status_out["status"] = "none"
            return {}, None

        orig_submit = collector.ThreadPoolExecutor.submit

        class _TimedOutFuture:
            def __init__(self, real_fut):
                self._real = real_fut

            def result(self, timeout=None):
                raise TimeoutError("forced timeout")

        def fake_submit(pool_self, fn, *args, **kwargs):
            fut = orig_submit(pool_self, fn, *args, **kwargs)
            if fn in (slow_sub, slow_dns) or getattr(fn, "side_effect", None) in (slow_sub, slow_dns):
                return _TimedOutFuture(fut)
            return fut

        with patch.object(collector.ThreadPoolExecutor, "submit", fake_submit):
            result = self._run_mocked_triage(sub_fn=slow_sub, dns_fn=slow_dns)

        time.sleep(0.45)
        self.assertEqual(result.lookup_status["subdomains"]["status"], "unavailable")
        self.assertEqual(result.lookup_status["dns"]["status"], "unavailable")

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

        # Zero accordions in Web UI and Intelligence panel stays below Documents on phone layout
        html_src = WEB_INDEX.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"<details|<summary|aria-expanded", html_src, re.I))
        intel_order = int(re.search(r"#intel\{order:(\d+)\}", html_src).group(1))
        assurance_order = int(re.search(r"#assurance\{order:(\d+)\}", html_src).group(1))
        self.assertGreater(intel_order, assurance_order)


if __name__ == "__main__":
    unittest.main()
