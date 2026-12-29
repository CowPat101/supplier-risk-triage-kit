"""Tests for the v3 web reviewer experience and CLI Markdown/HTML renderers."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import unittest

from supplier_triage import assurance as a
from supplier_triage.engine import run_triage
from supplier_triage.models import FetchedDocument, TriageResult
from supplier_triage.renderer import render_html, render_markdown
from supplier_triage.server import TriageWebApp


WEB_INDEX = Path(__file__).resolve().parent.parent / "src" / "supplier_triage" / "web" / "index.html"


def _sample_docs() -> list[FetchedDocument]:
    return [
        FetchedDocument(
            requested_url="https://acme-cloud.example/security",
            final_url="https://acme-cloud.example/security",
            http_status=200,
            outcome="ok",
            category="Trust & Security",
            title="Acme Cloud Security",
            extracted_text=(
                "Acme Cloud holds ISO/IEC 27001 and SOC 2 Type II certification. "
                "All data is encrypted in transit via TLS 1.3 and at rest using AES-256. "
                "Enterprise customers receive SAML SSO, MFA and RBAC."
            ),
            char_count=210,
            note="Fetched cleanly.",
            fetched_at_london="2026-12-28 22:45 GMT",
        ),
        FetchedDocument(
            requested_url="https://acme-cloud.example/certs/ce-plus.pdf",
            final_url="https://acme-cloud.example/certs/ce-plus.pdf",
            http_status=200,
            outcome="ok",
            category="Certifications & ISO",
            title="Cyber Essentials Plus Certificate",
            extracted_text="IASME Cyber Essentials Plus certificate valid until 2027-01-20.",
            char_count=62,
            is_pdf=True,
            pdf_metadata={"size_bytes": 48210},
            note="PDF parsed.",
            fetched_at_london="2026-12-28 22:45 GMT",
        ),
    ]


def _v3_assurance_documents() -> list[dict]:
    t = "https://trust.acme-cloud.example/"
    return [
        a.row("iso27001", "ISO 27001 Certificate", a.PUBLIC, "https://acme-cloud.example/iso.pdf", "", "Public PDF",
              issuer="Northgate", identifier="IS 742910", expires="2027-01-10", freshness="expiring_soon"),
        a.row("soc2", "SOC 2 Type II Report (2026)", a.GATED, t, "", "Trust centre listing"),
        a.row("pen_test", "Penetration Test Summary", a.GATED, t, "", "Trust centre listing"),
        a.row("dlp_controls", "", a.CLAIM, "https://acme-cloud.example/security", "We run DLP on endpoints.", "Vendor web page"),
        a.row("cyber_insurance", "", a.ABSENT),
    ]


def _v3_trust_centre() -> dict:
    t = "https://trust.acme-cloud.example/"
    return {"platform": "SafeBase", "url": t, "status": "read", "gated_documents": [{"title": "SOC 2 Type II Report (2026)", "type": "soc2", "url": t}],
            "access_request": "Please provide access to the following documents:\n- SOC 2 Type II Report (2026)\n- Penetration Test Summary",
            "unread": [{"title": "Data processing agreement", "url": "https://acme-cloud.example/dpa", "reason": "The site refused access (HTTP 403)."}],
            "skipped": ["threat signals (time ran out)"]}


def _v3_intelligence() -> dict:
    return {
        "score_mode": "unscored_by_default",
        "checked_at": "2026-12-28T22:45:00Z",
        "signals": [
            {
                "id": "kev_exposure",
                "label": "CISA KEV Exposure",
                "status": "clear",
                "summary": "No publicly cited supplier CVEs match the CISA KEV catalogue.",
                "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                "checked_at": "2026-12-28T22:45:00Z",
                "confidence": "medium",
                "details": {"matched_cves": []},
            },
            {
                "id": "security_txt",
                "label": "security.txt",
                "status": "info",
                "summary": "Valid RFC 9116 security.txt published with PGP key and contact address.",
                "url": "https://acme-cloud.example/.well-known/security.txt",
                "checked_at": "2026-12-28T22:45:00Z",
                "confidence": "high",
                "details": {},
            },
            {
                "id": "email_security",
                "label": "Email Security",
                "status": "watch",
                "summary": "DMARC policy is p=none (monitoring only); SPF softfail (~all).",
                "url": "https://cloudflare-dns.com/dns-query?name=_dmarc.acme-cloud.example&type=TXT",
                "checked_at": "2026-12-28T22:45:00Z",
                "confidence": "high",
                "details": {"dmarc": "none", "spf": "~all"},
            },
            {
                "id": "hibp_breaches",
                "label": "HIBP Breaches",
                "status": "alert",
                "summary": "One historical verified catalogue record for acme-cloud.example (2023-08-12). Confirm ownership and remediation.",
                "url": "https://haveibeenpwned.com/api/v3/breaches",
                "checked_at": "2026-12-28T22:45:00Z",
                "confidence": "high",
                "details": {"matches": 1},
            },
            {
                "id": "regulatory_actions",
                "label": "Regulatory Actions",
                "status": "ask_vendor",
                "summary": "No automated match in public ICO action feed; confirm any regulatory investigations directly.",
                "url": "https://ico.org.uk/action-weve-taken/enforcement/",
                "checked_at": "2026-12-28T22:45:00Z",
                "confidence": "low",
                "details": {},
            },
        ],
    }


def _v3_breach_history() -> dict:
    return {
        "domain": "acme-cloud.example",
        "status": "REVIEW",
        "reason": "verified_match",
        "checked_at": "2026-12-28T22:45:00Z",
        "provider_url": "https://haveibeenpwned.com/",
        "source_url": "https://haveibeenpwned.com/api/v3/breaches",
        "licence_url": "https://creativecommons.org/licenses/by/4.0/",
        "matches": [
            {
                "name": "AcmeCloudLegacy",
                "breach_date": "2023-08-12",
                "source_url": "https://haveibeenpwned.com/api/v3/breaches",
            }
        ],
    }


def _build_v3_result(
    *,
    with_v3_fields: bool = True,
    with_breach_history: bool = False,
) -> TriageResult:
    result = run_triage(
        "https://acme-cloud.example",
        vendor_name="Acme Cloud Ltd",
        use_case="Enterprise document workflow",
        sensitive_data=True,
        autonomous_writes=False,
        ai_applicable=True,
        prefetched_documents=_sample_docs(),
    )
    if with_v3_fields:
        setattr(result, "assurance_documents", _v3_assurance_documents())
        setattr(result, "trust_centre", _v3_trust_centre())
        setattr(result, "intelligence", _v3_intelligence())
        # Set explicit confidence on the first two findings; leave the rest to provenance derivation
        if len(result.findings) >= 2:
            setattr(result.findings[0], "confidence", "high")
            setattr(result.findings[1], "confidence", "low")
    else:
        result.assurance_documents = []
        result.trust_centre = {}
        result.intelligence = {}
    if with_breach_history:
        result.breach_history = _v3_breach_history()
    return result


def _v3_payload_dict(result: TriageResult) -> dict:
    data = result.to_dict(include_preview=True)
    if hasattr(result, "assurance_documents"):
        data["assurance_documents"] = getattr(result, "assurance_documents")
    if hasattr(result, "trust_centre"):
        data["trust_centre"] = getattr(result, "trust_centre")
    if hasattr(result, "intelligence"):
        data["intelligence"] = getattr(result, "intelligence")
    for idx, f in enumerate(result.findings):
        if hasattr(f, "confidence"):
            data["findings"][idx]["confidence"] = getattr(f, "confidence")
    return {
        "run_id": "v3testrun001",
        "benchmark_slug": None,
        "result": data,
        "check_questions": {},
        "exports": {},
    }


def _unsafe():
    return {**a.row("bcp_dr", "", a.CLAIM, "", "Claimed continuity plan.", "Vendor web page"), "url": "javascript:alert(1)"}


class TestV3Renderer(unittest.TestCase):
    def test_exports_group_documents_and_merge_requests(self) -> None:
        result = _build_v3_result(with_v3_fields=True, with_breach_history=True)
        result.assurance_documents.append(_unsafe())
        md, page = render_markdown(result), render_html(result)
        for out in (md, page):
            self.assertLess(out.index("Could not read"), out.index("Assurance Documents"))
            self.assertLess(out.index("Public documents"), out.index("Request access"))
            for text in ("IS 742910", "Northgate", "SOC 2 Type II Report (2026)", "HTTP 403", "threat signals", "CISA KEV Exposure", "Have I Been Pwned"):
                self.assertIn(text, out)
            self.assertIn("Not found: Cyber insurance", out)
            self.assertEqual(out.count("Please provide access"), 1)
            self.assertIsNone(re.search(r"<details|<summary|aria-expanded", out, re.I))
        self.assertIn("https://acme-cloud.example/certs/ce-plus.pdf", md)
        self.assertNotIn("javascript:alert(1)", page)

    def test_empty_states_and_breach_history_fallback(self) -> None:
        # 1. Completely omitted v3 fields and no breach_history
        plain = _build_v3_result(with_v3_fields=False, with_breach_history=False)
        md_plain = render_markdown(plain)
        html_plain = render_html(plain)

        self.assertIn("No public assurance documents catalogued", md_plain)
        self.assertNotIn("Public intelligence", md_plain)
        self.assertIn("No public assurance documents catalogued", html_plain)
        self.assertIn("Unscored by default", html_plain)
        self.assertIn("No public threat intelligence signals captured", html_plain)

        # 2. Intelligence omitted, breach_history present -> graceful fallback
        fallback = _build_v3_result(with_v3_fields=False, with_breach_history=True)
        md_fb = render_markdown(fallback)
        html_fb = render_html(fallback)

        self.assertIn("Public intelligence (unscored)", md_fb)
        self.assertIn("Have I Been Pwned", md_fb)
        self.assertIn("2023-08-12", md_fb)
        self.assertIn("Have I Been Pwned", html_fb)
        self.assertIn("AcmeCloudLegacy", html_fb)


class TestV3WebUI(unittest.TestCase):
    def test_index_html_static_structure_and_rules(self) -> None:
        res = TriageWebApp().handle_get("/")
        self.assertEqual(res.status, 200)
        body = res.body.decode("utf-8")
        self.assertNotIn("experimental", body.lower())
        self.assertIn("--primary:#1f6a4c", body)
        self.assertIsNone(re.search(r"<details|<summary|aria-expanded", body, re.I))
        order = [body.index(f'id="{i}"') for i in ("unread", "assurance", "ask", "checks", "intel")]
        self.assertEqual(order, sorted(order))
        self.assertNotIn("Documentation Library", body)

    def test_index_html_is_ready_for_phones(self) -> None:
        body = WEB_INDEX.read_text(encoding="utf-8")
        field = re.search(r'<input id="vendor"[^>]*>', body)[0]
        for attr in ('inputmode="url"', 'enterkeyhint="search"', 'autocapitalize="off"', 'autocorrect="off"'):
            self.assertIn(attr, field)
        for rule in ("viewport-fit=cover", "env(safe-area-inset-bottom)", "prefers-reduced-motion:reduce", "min-height:44px"):
            self.assertIn(rule, body)
        order = [int(re.search(rf"#{i}{{order:(\d+)}}", body)[1]) for i in ("verdict", "unread", "assurance", "ask", "rag", "checks", "intel")]
        self.assertEqual(order, sorted(order))

    def test_index_html_js_renders_v3_fallback_and_empty_states(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node binary not available for JS execution check")

        html_src = WEB_INDEX.read_text(encoding="utf-8")
        m = re.search(r"<script>([\s\S]*?)</script>", html_src)
        self.assertIsNotNone(m, "Expected inline <script> block in index.html")
        js_code = m.group(1)

        full_payload = _v3_payload_dict(_build_v3_result(with_v3_fields=True, with_breach_history=True))
        # Add an unsafe URL to verify client-side safeHref guard
        full_payload["result"]["assurance_documents"].append(_unsafe())
        fallback_payload = _v3_payload_dict(_build_v3_result(with_v3_fields=False, with_breach_history=True))
        empty_payload = _v3_payload_dict(_build_v3_result(with_v3_fields=False, with_breach_history=False))
        empty_payload["result"]["follow_up_questions"] = []

        harness = r"""
const fs = require("fs");
const vm = require("vm");
const fixtures = JSON.parse(fs.readFileSync(0, "utf8"));

function makeEl(id) {
  const classes = new Set();
  const attrs = {};
  const listeners = {};
  const el = {
    id,
    value: "",
    innerHTML: "",
    textContent: "",
    disabled: false,
    dataset: {},
    style: {},
    classList: {
      add: (...cs) => cs.forEach((c) => classes.add(c)),
      remove: (...cs) => cs.forEach((c) => classes.delete(c)),
      toggle: (c, force) => {
        if (force === undefined) {
          if (classes.has(c)) classes.delete(c); else classes.add(c);
        } else if (force) {
          classes.add(c);
        } else {
          classes.delete(c);
        }
      },
      contains: (c) => classes.has(c),
    },
    setAttribute: (k, v) => { attrs[k] = String(v); },
    getAttribute: (k) => (k in attrs ? attrs[k] : null),
    addEventListener: (ev, fn) => { listeners[ev] = listeners[ev] || []; listeners[ev].push(fn); },
    querySelector: () => ({ textContent: "Copy all", dataset: {} }),
    closest: () => null,
    _emit: async (ev, e) => { for (const fn of (listeners[ev] || [])) await fn(e); },
    _classes: classes,
  };
  return el;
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
elements["vendor"].value = "acme-cloud.example";

let copiedText = "";
let currentPayload = null;

const sandbox = {
  URL,
  console,
  setTimeout: () => 0,
  location: { href: "http://localhost:8080/" },
  navigator: {
    clipboard: {
      writeText: async (t) => { copiedText = t; },
    },
  },
  document: {
    body: { dataset: { mode: "light" }, appendChild: () => {} },
    getElementById: (id) => elements[id],
    querySelectorAll: () => [],
    createElement: () => ({ style: {}, setAttribute: () => {}, select: () => {}, remove: () => {} }),
  },
  fetch: async () => ({
    ok: true,
    status: 200,
    json: async () => currentPayload,
  }),
};

vm.runInNewContext(fixtures.js_code, sandbox);

(async () => {
  async function runScenario(p) {
    currentPayload = p;
    copiedText = "";
    await elements["triage-form"]._emit("submit", { preventDefault: () => {} });
    if (!elements["copyq"].disabled && elements["copyq"].onclick) {
      await elements["copyq"].onclick({ currentTarget: elements["copyq"] });
    }
    return {
      unread_html: elements["unread"].innerHTML,
      acount: elements["acount"].textContent,
      tc_html: elements["tc-slot"].innerHTML,
      adoc_html: elements["adoc-body"].innerHTML,
      intel_html: elements["intel"].innerHTML,
      rows_html: elements["rows"].innerHTML,
      qcount: elements["qcount"].textContent,
      qsplit: elements["qsplit"].textContent,
      qlist_html: elements["qlist"].innerHTML,
      qempty_hidden: elements["qempty"].classList.contains("hidden"),
      copied: copiedText,
    };
  }

  const out = {
    full: await runScenario(fixtures.full),
    fallback: await runScenario(fixtures.fallback),
    empty: await runScenario(fixtures.empty),
  };
  process.stdout.write(JSON.stringify(out));
})();
"""
        proc = subprocess.run(
            [node, "-e", harness],
            input=json.dumps(
                {
                    "js_code": js_code,
                    "full": full_payload,
                    "fallback": fallback_payload,
                    "empty": empty_payload,
                }
            ),
            text=True,
            capture_output=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, f"Node harness failed: {proc.stderr}")
        out = json.loads(proc.stdout)

        full = out["full"]
        self.assertIn("HTTP 403", full["unread_html"])
        self.assertIn("https://acme-cloud.example/dpa", full["unread_html"])
        self.assertIn("threat signals", full["unread_html"])
        self.assertEqual(full["acount"], "3")
        self.assertIn("SafeBase trust centre", full["tc_html"])
        docs = full["adoc_html"]
        self.assertLess(docs.index("Public documents"), docs.index("Request access"))
        self.assertLess(docs.index("Request access"), docs.index("Vendor claims"))
        for text in ("IS 742910", "Expiring soon", "Not found in what could be read:</b> Cyber insurance"):
            self.assertIn(text, docs)
        self.assertNotIn('data-doc-status="Not found"', docs)
        self.assertEqual(docs.count("Copy request"), 1)
        self.assertNotIn("javascript:alert(1)", docs)
        for cls in ("clear", "info", "watch", "alert", "ask_vendor"):
            self.assertIn(f"ist-{cls}", full["intel_html"])
        self.assertEqual(full["rows_html"].count("<article"), 22)
        self.assertEqual(full["copied"].count("Please provide access"), 1)
        for chunk in (docs, full["intel_html"], full["rows_html"], full["qlist_html"]):
            self.assertIsNone(re.search(r"<details|<summary|aria-expanded", chunk, re.I))

        fb = out["fallback"]
        self.assertEqual(fb["acount"], "0")
        self.assertIn("Ask Vendor", fb["adoc_html"])
        self.assertIn("AcmeCloudLegacy", fb["intel_html"])
        self.assertIn("CC BY 4.0", fb["intel_html"])

        empty = out["empty"]
        self.assertEqual((empty["acount"], empty["tc_html"], empty["unread_html"], empty["qcount"]), ("0", "", "", "0"))
        self.assertFalse(empty["qempty_hidden"])


if __name__ == "__main__":
    unittest.main()
