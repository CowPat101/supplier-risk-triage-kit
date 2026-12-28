# AI & SaaS Supplier Risk Triage Kit (`srtk`)

An open-source, zero-dependency Python 3 toolkit and lightweight Web UI for rapid **Third-Party Risk Management (TPRM)** and **AI/Agentic supplier triage** built strictly on **100% public vendor evidence**.

## Key Principles

- **100% Public Evidence Only**: Fetches only live public pages (trust centres, security overviews, ISO certificate PDFs, privacy policies, DPAs, subprocessor registers, status pages, `/.well-known/security.txt`, and the unauthenticated NVD CVE API v2.0). Never stores or assumes confidential, NDA, or internal organisational data.
- **Zero Fabricated Claims or URLs**: Every `GREEN`, `AMBER`, or `RED` finding cites exact HTTP `200` URLs fetched live during that run alongside a verbatim evidence snippet. Anything absent, ambiguous, bot-blocked (`403`/Cloudflare), or locked inside a JavaScript-only SPA portal is honestly marked **`Ask Vendor`**.
- **Broader TPRM + AI/Agentic Rubric (18 Checks)**: Covers ISO 27001/27701/22301/42001 & SOC 2 Type II attestations, data residency & cross-border transfers, DPA/GDPR/UK GDPR, breach SLAs, SSO/MFA/RBAC, encryption, BCP/DR & uptime SLAs, `security.txt`/VDP/bug bounty, public CVE track record, retention/deletion, subprocessor transparency, and 7 AI/agentic controls (cleanly marked `N/A` for non-AI suppliers via `--no-ai`).
- **Zero-Hardcoding Cold-Domain Discovery (5–15s)**: Works out of the box on any unknown 20–100 person vendor from a bare domain. Concurrently parses homepage `<nav>`/`<footer>` links, `robots.txt` & `sitemap.xml`, probes `trust.`/`security.`/`status.`/`legal.`/`docs.`/`help.` subdomains, follows external Notion/GitBook/HelpScout/Intercom/Zendesk/GitHub docs, fingerprints third-party trust centres & status platforms (**Vanta, Drata, SafeBase, Secureframe, Sprinto, Whistic, Conveyor, OneTrust, Statuspage.io, Instatus, BetterStack, Cachet**), validates & extracts public `.pdf` certificates, and runs live public **TLS/HTTPS & HSTS** inspection within a configurable `--time-budget` (default `20s`).
- **Lightweight Runtime**: Pure Python 3.10+ standard library (zero third-party runtime dependencies), ideal for low-memory environments including Raspberry Pi (arm64).

---

## Quickstart

### Install locally (editable)

```bash
pip install --no-build-isolation --user -e .
```

Or run directly without installing:

```bash
PYTHONPATH=src python3 -m supplier_triage --help
```

### 1. Run a Single Supplier Triage (CLI)

```bash
# Tier 1 (Deep Review — sensitive data + autonomous writes)
srtk triage openai.com \
  --use-case "Autonomous coding agents connected to internal repositories" \
  --sensitive-data \
  --autonomous-writes \
  --output-dir output \
  --format md,html \
  --bundle-zip

# Tier 2 (Targeted Review — sensitive data, non-AI supplier)
srtk triage linear.app \
  --use-case "Internal engineering issue tracker" \
  --sensitive-data \
  --no-ai \
  --output-dir output

# Tier 3 (Fast-Track — low-risk SaaS)
srtk triage figma.com \
  --use-case "Public marketing wireframes" \
  --output-dir output
```

> **Shorthand**: `srtk linear.app --sensitive-data` automatically routes to `srtk triage`.

### 2. Launch the Lightweight TPRM Web UI & Document Puller

```bash
srtk serve --host 127.0.0.1 --port 8080 --benchmark-dir benchmark/output
```

Open `http://127.0.0.1:8080` in your browser to:
- Enter any company name or domain, toggle **Sensitive Data**, **Autonomous Writes**, and **AI/Agentic Controls**, and click **Run Triage & Pull Docs**.
- Browse the **Pulled Public Documentation Library** filtered across 7 TPRM categories (`Certifications & ISO`, `Trust & Security`, `Privacy & DPA`, `Subprocessors`, `Resilience & Status`, `Vulnerability & Advisories`, `AI Governance`) and click **Download Document Bundle (ZIP)** to save the full public evidence pack.
- Inspect the **Interactive One-Page Triage Brief** and export **Markdown** or print-friendly **HTML** in one click, or load any pre-run benchmark brief.

### 3. Run the 10-Vendor Benchmark

```bash
srtk benchmark --config benchmark/vendors.json --output-dir benchmark/output --format md,html
```

---

## Architecture

```text
supplier-risk-triage-kit/
├── rubric/rubric.json              # Structured 18-check TPRM + AI rubric & tier rules
├── docs/RUBRIC.md                  # UK English rubric reference & evaluation criteria
├── benchmark/
│   ├── vendors.json                # 10 real public SaaS/AI vendors across Tiers 1–3
│   └── output/                     # Live-verified Markdown, HTML, and JSON briefs
├── src/supplier_triage/
│   ├── models.py                   # Data models & public serialisation
│   ├── rubric.py                   # Rubric loader & deterministic Tier 1/2/3 engine
│   ├── collector.py                # Polite HTTP collector, PDF inspector, security.txt & NVD lookup
│   ├── evaluator.py                # High-precision 18-check evaluator with strict citation guard
│   ├── questions.py                # 3–5 context-prioritised follow-up question generator
│   ├── renderer.py                 # One-page Markdown, print-friendly HTML & ZIP evidence bundler
│   ├── engine.py                   # End-to-end orchestration
│   ├── server.py                   # Lightweight stdlib Web UI & REST API server
│   ├── cli.py                      # `srtk` / `supplier-triage` CLI entrypoint
│   └── web/index.html              # Zero-build-step executive Web UI
└── tests/                          # Unit & integration tests (unittest)
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Licence

Released under the [MIT License](LICENSE).
