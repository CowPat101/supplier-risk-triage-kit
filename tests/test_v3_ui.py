"""Tests for the v3 web reviewer experience and CLI Markdown/HTML renderers."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import unittest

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
    return [
        {
            "type": "iso27001",
            "label": "ISO/IEC 27001",
            "title": "ISO/IEC 27001:2022 Certificate",
            "status": "Verified",
            "issuer": "BSI Assurance UK",
            "identifier": "IS 742910",
            "issued": "2025-05-10",
            "expires": "2028-05-09",
            "freshness": "current",
            "url": "https://directory.bsigroup.example/cert/IS-742910",
            "gated": False,
            "provenance": "Registry Verified",
            "summary": "Active ISO/IEC 27001:2022 certificate verified in public registrar directory.",
            "confidence": "high",
        },
        {
            "type": "soc2",
            "label": "SOC 2 Type II",
            "title": "SOC 2 Type II Report (2026)",
            "status": "Gated",
            "issuer": "Independent CPA Firm",
            "identifier": "",
            "issued": "2026-04-01",
            "expires": "2027-04-01",
            "freshness": "current",
            "url": "https://trust.acme-cloud.example/docs/soc2-type2",
            "gated": True,
            "provenance": "Trust Centre Listing",
            "summary": "Listed in SafeBase trust centre behind NDA access request.",
            "confidence": "medium",
        },
        {
            "type": "cyber_essentials",
            "label": "Cyber Essentials Plus",
            "title": "IASME Cyber Essentials Plus PDF",
            "status": "Found",
            "issuer": "IASME Consortium",
            "identifier": "CE-2026-9912",
            "issued": "2026-01-20",
            "expires": "2027-01-20",
            "freshness": "expiring_soon",
            "url": "https://acme-cloud.example/certs/ce-plus.pdf",
            "gated": False,
            "provenance": "Public PDF",
            "summary": "Public PDF certificate expiring within 30 days.",
            "confidence": "high",
        },
        {
            "type": "pci_dss",
            "label": "PCI DSS AoC",
            "title": "PCI DSS v4.0 Attestation of Compliance",
            "status": "Found",
            "issuer": "Qualified Security Assessor",
            "identifier": "PCI-4012",
            "issued": "2024-06-01",
            "expires": "2025-06-01",
            "freshness": "expired",
            "url": "https://acme-cloud.example/certs/pci-aoc.pdf",
            "gated": False,
            "provenance": "Public PDF",
            "summary": "Published Attestation of Compliance is past its stated expiry date.",
            "confidence": "medium",
        },
        {
            "type": "pen_test",
            "label": "Penetration Test",
            "title": "Annual External Penetration Test",
            "status": "Self-Claimed",
            "issuer": "",
            "identifier": "",
            "issued": "",
            "expires": "",
            "freshness": "undated",
            "url": "https://acme-cloud.example/security",
            "gated": False,
            "provenance": "Vendor Web Page",
            "summary": "Security page states annual penetration testing without report or date.",
            "confidence": "low",
        },
        {
            "type": "bcp_dr",
            "label": "BCP / DR Plan",
            "title": "Business Continuity & Disaster Recovery Summary",
            "status": "Missing",
            "issuer": "",
            "identifier": "",
            "issued": "",
            "expires": "",
            "freshness": "unknown",
            "url": "",
            "gated": False,
            "provenance": "Missing",
            "summary": "No public business continuity or DR test evidence located.",
            "confidence": "low",
        },
    ]


def _v3_trust_centre() -> dict:
    return {
        "platform": "SafeBase",
        "url": "https://trust.acme-cloud.example/",
        "gated_documents": [
            {
                "title": "SOC 2 Type II Report (2026)",
                "type": "soc2",
                "url": "https://trust.acme-cloud.example/docs/soc2-type2",
                "ask_question": "Please grant access to the latest SOC 2 Type II report listed in your SafeBase trust centre.",
            },
            {
                "title": "2026 Penetration Test Executive Summary",
                "type": "pen_test",
                "url": "https://trust.acme-cloud.example/docs/pentest-summary",
                "ask_question": "Please share the redacted 2026 penetration test executive summary and remediation status.",
            },
        ],
    }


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


class TestV3Renderer(unittest.TestCase):
    def test_markdown_includes_assurance_intelligence_confidence_and_merged_ask_pack(self) -> None:
        result = _build_v3_result(with_v3_fields=True, with_breach_history=True)
        md = render_markdown(result)

        # Assurance Documents table & Trust Centre
        self.assertIn("## Assurance Documents", md)
        self.assertIn("**Trust Centre:** **SafeBase**", md)
        self.assertIn("https://trust.acme-cloud.example/", md)
        self.assertIn("ISO/IEC 27001", md)
        self.assertIn("IS 742910", md)
        self.assertIn("**Verified**", md)
        self.assertIn("**Gated**", md)
        self.assertIn("**Self-Claimed**", md)
        self.assertIn("**Missing**", md)
        self.assertIn("`Current`", md)
        self.assertIn("`Expiring soon`", md)
        self.assertIn("`Expired`", md)
        self.assertIn("`Undated`", md)
        self.assertIn("`Registry Verified`", md)
        self.assertIn("https://directory.bsigroup.example/cert/IS-742910", md)

        # Intelligence panel (unscored by default)
        self.assertIn("## Public intelligence (unscored)", md)
        self.assertIn("Unscored by default", md)
        self.assertIn("CISA KEV Exposure", md)
        self.assertIn("**Clear**", md)
        self.assertIn("**Watch**", md)
        self.assertIn("**Alert**", md)
        self.assertIn("Have I Been Pwned", md)
        self.assertIn("CC BY 4.0", md)

        # Per-finding confidence
        self.assertIn("`High confidence`", md)
        self.assertIn("`Low confidence`", md)

        # Merged Ask Vendor pack
        self.assertIn("## Targeted Follow-Up Questions (Ask Vendor Pack)", md)
        self.assertIn("[Check Gap |", md)
        self.assertIn("[Gated Doc Request | SOC 2 — SOC 2 Type II Report (2026)]", md)
        self.assertIn("https://trust.acme-cloud.example/docs/soc2-type2", md)
        self.assertIn("https://trust.acme-cloud.example/docs/pentest-summary", md)

        # No accordions
        self.assertIsNone(re.search(r"<details|<summary|aria-expanded", md, re.I))

    def test_html_includes_v3_panels_and_rejects_unsafe_urls(self) -> None:
        result = _build_v3_result(with_v3_fields=True, with_breach_history=True)
        # Inject an unsafe javascript: URL to ensure it is never rendered as an href
        docs = getattr(result, "assurance_documents")
        docs.append(
            {
                "type": "dlp_controls",
                "label": "DLP Controls",
                "title": "DLP Overview",
                "status": "Self-Claimed",
                "issuer": "",
                "identifier": "",
                "issued": "",
                "expires": "",
                "freshness": "undated",
                "url": "javascript:alert(1)",
                "gated": False,
                "provenance": "Vendor Web Page",
                "summary": "Claimed DLP controls.",
                "confidence": "low",
            }
        )
        html_doc = render_html(result)

        self.assertIn("<!DOCTYPE html>", html_doc)
        self.assertIn("--accent: #1f6a4c;", html_doc)
        self.assertIn("<h2>Assurance Documents</h2>", html_doc)
        self.assertIn("Trust Centre: SafeBase", html_doc)
        self.assertIn("IS 742910", html_doc)
        self.assertIn("Expiring soon", html_doc)
        self.assertIn("Expired", html_doc)
        self.assertIn("Unscored by default", html_doc)
        self.assertIn("CISA KEV Exposure", html_doc)
        self.assertIn("High confidence", html_doc)
        self.assertIn("Check Gap", html_doc)
        self.assertIn("Gated Doc Request", html_doc)
        self.assertIn("https://trust.acme-cloud.example/docs/soc2-type2", html_doc)
        self.assertNotIn("javascript:alert(1)", html_doc)
        self.assertIsNone(re.search(r"<details|<summary|aria-expanded", html_doc, re.I))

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
        app = TriageWebApp()
        res = app.handle_get("/")
        self.assertEqual(res.status, 200)
        body = res.body.decode("utf-8")

        # Experimental badge clearly visible in header
        self.assertIn('class="expbadge"', body)
        self.assertIn(">Experimental</span>", body)

        # Caviar Expressive visual style tokens & fonts
        self.assertIn("Plus Jakarta Sans", body)
        self.assertIn("JetBrains Mono", body)
        self.assertIn("--primary:#1f6a4c", body)
        self.assertIn("--bg:#e9eef2", body)

        # No accordions or pull-down tabs
        self.assertIsNone(re.search(r"<details|<summary|aria-expanded", body, re.I))

        # All v3 reviewer panel IDs & labels
        for marker in (
            'id="assurance"',
            'id="tc-slot"',
            'id="adoc-body"',
            'id="intel"',
            'id="ask"',
            'id="copyq"',
            'id="checks"',
            "Unscored by default",
            "Gated Doc Request",
            "Check Gap",
            "Assurance Documents",
            "Pulled Public Documentation Library",
            "Run Triage &amp; Pull Docs",
        ):
            self.assertIn(marker, body)

        # Desktop table -> mobile cards responsive rule
        self.assertIn(".adoc-table thead{display:none}", body)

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
        full_payload["result"]["assurance_documents"].append(
            {
                "type": "dlp_controls",
                "label": "DLP Controls",
                "title": "DLP Policy",
                "status": "Self-Claimed",
                "issuer": "",
                "identifier": "",
                "issued": "",
                "expires": "",
                "freshness": "undated",
                "url": "javascript:alert(1)",
                "gated": False,
                "provenance": "Vendor Web Page",
                "summary": "Claimed DLP controls.",
                "confidence": "low",
            }
        )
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
    querySelector: () => ({ textContent: "Copy all" }),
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
  "intel","checks","filters","rows","library","cats","docs"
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

        # 1. Full v3 fixture checks
        full = out["full"]
        self.assertEqual(full["acount"], "7")
        self.assertIn("Trust Centre · SafeBase", full["tc_html"])
        self.assertIn("https://trust.acme-cloud.example/", full["tc_html"])
        self.assertIn("2 gated", full["tc_html"])
        self.assertIn("ISO/IEC 27001", full["adoc_html"])
        self.assertIn("IS 742910", full["adoc_html"])
        self.assertIn("ast-verified", full["adoc_html"])
        self.assertIn("ast-gated", full["adoc_html"])
        self.assertIn("ast-self-claimed", full["adoc_html"])
        self.assertIn("ast-missing", full["adoc_html"])
        self.assertIn("afresh-current", full["adoc_html"])
        self.assertIn("afresh-expiring_soon", full["adoc_html"])
        self.assertIn("afresh-expired", full["adoc_html"])
        self.assertIn("afresh-undated", full["adoc_html"])
        self.assertIn("Registry Verified", full["adoc_html"])
        self.assertNotIn("javascript:alert(1)", full["adoc_html"])

        # Intelligence panel
        self.assertIn("Unscored by default", full["intel_html"])
        self.assertIn("CISA KEV Exposure", full["intel_html"])
        self.assertIn("ist-clear", full["intel_html"])
        self.assertIn("ist-info", full["intel_html"])
        self.assertIn("ist-watch", full["intel_html"])
        self.assertIn("ist-alert", full["intel_html"])
        self.assertIn("ist-ask_vendor", full["intel_html"])
        self.assertIn("Have I Been Pwned", full["intel_html"])

        # Per-finding confidence chips on inline check rows
        self.assertIn('data-confidence="high"', full["rows_html"])
        self.assertIn('data-confidence="low"', full["rows_html"])
        self.assertIn("High confidence", full["rows_html"])
        self.assertIn("Low confidence", full["rows_html"])

        # Merged Ask Vendor pack + Copy all output
        self.assertIn("Check Gap", full["qlist_html"])
        self.assertIn("Gated Doc Request", full["qlist_html"])
        self.assertIn("2 gated", full["qsplit"])
        self.assertTrue(full["qempty_hidden"])
        self.assertIn("[Check Gap |", full["copied"])
        self.assertIn("[Gated Doc Request | SOC 2]", full["copied"])
        self.assertIn("(Gate: https://trust.acme-cloud.example/docs/soc2-type2)", full["copied"])

        # No accordions anywhere in rendered DOM
        for html_chunk in (full["adoc_html"], full["intel_html"], full["rows_html"], full["qlist_html"]):
            self.assertIsNone(re.search(r"<details|<summary|aria-expanded", html_chunk, re.I))

        # 2. Fallback to breach_history when intelligence is absent
        fb = out["fallback"]
        self.assertEqual(fb["acount"], "0")
        self.assertIn("Ask Vendor", fb["adoc_html"])
        self.assertIn("Unscored by default", fb["intel_html"])
        self.assertIn("HIBP Breaches", fb["intel_html"])
        self.assertIn("AcmeCloudLegacy", fb["intel_html"])
        self.assertIn("CC BY 4.0", fb["intel_html"])

        # 3. Clean empty states when all v3 fields & questions omitted
        empty = out["empty"]
        self.assertEqual(empty["acount"], "0")
        self.assertEqual(empty["tc_html"], "")
        self.assertIn("Ask Vendor", empty["adoc_html"])
        self.assertIn("Unscored by default", empty["intel_html"])
        self.assertIn("Ask Vendor", empty["intel_html"])
        self.assertEqual(empty["qcount"], "0")
        self.assertFalse(empty["qempty_hidden"])


if __name__ == "__main__":
    unittest.main()
