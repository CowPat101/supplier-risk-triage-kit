<p align="center">
  <img src="docs/media/banner.svg" alt="Supplier Risk Triage Kit — public-evidence third-party and AI supplier risk triage" width="100%">
</p>

<p align="center"><strong>Give it a supplier's domain and it finds that supplier's public security, privacy, and compliance documents, checks them against a third-party risk rubric, and writes a one-page triage brief that cites the exact source for every finding.</strong></p>

<p align="center">
  <img src="docs/media/demo.gif" alt="Live walkthrough of the Web UI: typing cal.com, running the triage, browsing the Pulled Documentation Library, and reading the generated Triage Brief" width="100%">
</p>

<p align="center"><em>Live Web UI run on <code>cal.com</code>: enter a domain, pull the public documentation library, and read the triage brief with its tier, RAG counts, and cited sources.</em></p>

## Project Status

- **Stage:** v1 Shipped
- **Last updated:** 2026-12-28

**Working now**

- The CLI and local Web UI triage a supplier from a bare domain, using public documents only, and write a brief that cites the source for each finding.
- The repository includes a Vercel serverless adapter (`api/index.py` and `vercel.json`) for that Web UI.
- The README records the unit test suite at 39/39 passed.

**Up next**

- No next milestone is recorded in this repository.

## Why it exists

Before a new supplier is onboarded, someone has to find its trust centre, privacy notice, DPA, subprocessor list, certificates, and status page, then work out what is actually evidenced and what still needs asking. That evidence is scattered across the supplier's own site, hosted documentation portals, and third-party trust centres, and small or little-known suppliers often have no obvious security page at all.

The Supplier Risk Triage Kit (<code>srtk</code>) does that first pass automatically from public sources, so a reviewer starts from a cited brief and a short list of gaps rather than a blank page. It is for security, procurement, and third-party risk reviewers triaging SaaS, AI, and general suppliers.

- **Public evidence only, with exact URLs.** Every Green, Amber, or Red finding cites a public URL fetched live during that run, with a short evidence snippet.
- **Honest gaps.** Anything not publicly stated, blocked, or hidden behind a JavaScript-only portal is marked **Ask Vendor**. It is never guessed.
- **Works on unknown suppliers.** Starting from a bare domain, it discovers governance pages, trust centres, status pages, and linked PDFs, including on small 20–100 person vendors with no dedicated security site.
- **Zero runtime dependencies.** Pure Python standard library, with a CLI and a lightweight local Web UI.

## How it works

1. **Discover.** From the bare domain, <code>srtk</code> reads the homepage navigation and footer, <code>robots.txt</code>, and <code>sitemap.xml</code>, probes common subdomains such as <code>trust.</code>, <code>security.</code>, <code>status.</code>, and <code>legal.</code>, and follows linked documentation hosts. It recognises hosted trust centres and status platforms (for example Vanta, Drata, SafeBase, and Statuspage) even when they render client-side.
2. **Collect.** Pages and linked PDFs are fetched in parallel within a time budget. PDF text is extracted (using <code>pdftotext</code> when available, otherwise a standard-library fallback). It also checks <code>/.well-known/security.txt</code>, runs a live TLS/HTTPS and HSTS inspection, and queries the public NVD CVE API.
3. **Evaluate and tier.** Each check in the rubric is rated Green, Amber, Red, Ask Vendor, or N/A, with sources ranked for relevance to that check. Self-claimed certifications without a published certificate are rated Amber rather than Green. The supplier is placed in Tier 1 (Deep Review), Tier 2 (Targeted Review), or Tier 3 (Fast-Track) from the use-case flags, and a Tier 3 result is raised to Tier 2 when public privacy documents show the supplier acts as a data processor or handles special-category data.
4. **Report.** It writes a one-page Triage Brief (Markdown and HTML) with the tier, the RAG breakdown, cited URLs, and 3–5 prioritised follow-up questions, plus a categorised Pulled Documentation Library and an optional ZIP evidence bundle.

The rubric has 18 checks: 11 core TPRM, security, resilience, and privacy checks, plus 7 AI and agentic checks that can be marked N/A with <code>--no-ai</code>. Full criteria are in [docs/RUBRIC.md](docs/RUBRIC.md).

```mermaid
flowchart LR
    A["Bare domain or URL<br/>+ use-case flags"] --> B["Cold-domain discovery<br/>nav/footer, robots.txt, sitemap,<br/>subdomains, trust centres"]
    B --> C["Parallel collector<br/>pages, PDFs, security.txt,<br/>TLS/HSTS, NVD CVEs"]
    C --> D["Rubric evaluator<br/>Green / Amber / Red /<br/>Ask Vendor / N/A"]
    D --> E["Tiering<br/>Tier 1 / 2 / 3<br/>+ privacy-signal escalation"]
    E --> F["Triage Brief<br/>Markdown + HTML"]
    E --> G["Pulled Documentation Library<br/>+ ZIP evidence bundle"]
```

## How to run

```bash
git clone https://github.com/CowPat101/supplier-risk-triage-kit.git && cd supplier-risk-triage-kit
pip install -e .
srtk triage cal.com
srtk serve
```

<code>srtk serve</code> starts the Web UI at <code>http://127.0.0.1:8080</code>. Without installing, use <code>PYTHONPATH=src python3 -m supplier_triage</code> in place of <code>srtk</code>. Requires Python 3.10 or later.

<details>
<summary>Full command reference</summary>

**Triage a supplier**

```bash
srtk triage openai.com \
  --use-case "Autonomous coding agents connected to internal repositories" \
  --sensitive-data \
  --autonomous-writes \
  --output-dir output \
  --format md,html \
  --bundle-zip
```

| Option | Purpose |
| :--- | :--- |
| <code>--name NAME</code> | Display name override. |
| <code>--use-case TEXT</code> | Intended business use case, recorded in the brief. |
| <code>--sensitive-data</code> | Supplier touches internal or sensitive data (Tier 2 or above). |
| <code>--autonomous-writes</code> | Supplier performs autonomous write or agentic actions (Tier 1). |
| <code>--no-ai</code> | Mark the AI and agentic checks as N/A for a non-AI supplier. |
| <code>--extra-url URL</code> | Extra public URL to fetch live (repeatable). |
| <code>--output-dir DIR</code> | Directory for rendered briefs (default <code>output</code>). |
| <code>--format md,html</code> | Output formats: <code>md</code>, <code>html</code>, or <code>md,html</code> (default). |
| <code>--bundle-zip</code> | Also write a ZIP public evidence pack. |
| <code>--max-pages N</code> | Maximum public pages to fetch (default 24). |
| <code>--timeout SECONDS</code> | Per-request HTTP timeout (default 6). |
| <code>--time-budget SECONDS</code> | Overall scrub time budget (default 20). |
| <code>--skip-nvd</code> | Skip the live NVD CVE lookup. |
| <code>--skip-tls</code> | Skip the live TLS/HSTS inspection. |

<code>srtk linear.app --sensitive-data</code> is shorthand for <code>srtk triage</code>.

**Web UI**

```bash
srtk serve --host 127.0.0.1 --port 8080 --benchmark-dir benchmark/output
```

**Benchmark a list of vendors**

```bash
srtk benchmark --config benchmark/vendors.json --output-dir benchmark/output --format md,html
```

**Tests**

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

See [docs/CLI.md](docs/CLI.md) for the full reference, outputs, and Web UI notes.

</details>

## Benchmarks and verification

Run `PYTHONPATH=src python3 benchmark/evaluate.py --errors` to check the grader offline against labelled public excerpts. See [accuracy measurements](benchmark/ACCURACY.md) for the separate validation set, evidence links and per-check results.

Measured on 28 December 2026 from this repository at commit <code>b323ac8</code>. Each vendor run is a cold CLI triage from the bare domain with default flags (AI checks applicable, no <code>--sensitive-data</code>, no <code>--autonomous-writes</code>, 20-second time budget). Live sites change, so later runs can differ.

| Run | Time | Tier | Green / Amber / Red / Ask Vendor / N/A | Pages fetched OK | PDFs pulled |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Unit test suite (<code>python3 -m unittest discover -s tests</code>) | 1.01 s | — | 39/39 passed | — | — |
| <code>plausible.io</code> | 6.5 s | Tier 2 (auto-escalated) | 11 / 1 / 0 / 6 / 0 | 24 / 25 | 0 |
| <code>buttondown.com</code> | 8.2 s | Tier 2 (auto-escalated) | 6 / 5 / 0 / 7 / 0 | 22 / 22 | 0 |
| <code>cal.com</code> | 15.1 s | Tier 3 | 14 / 0 / 0 / 4 / 0 | 25 / 26 | 1 |
| <code>slack.com</code> | 20.0 s | Tier 3 | 11 / 1 / 0 / 6 / 0 | 21 / 26 | 3 |

"Auto-escalated" means the run started as Tier 3 and was raised to Tier 2 because the supplier's public privacy documentation declares a GDPR / UK GDPR Article 28 processor role. <code>slack.com</code> reached the 20-second time budget, and 4 of its pages returned HTTP 403 to the collector.

## Visual gallery

<p align="center">
  <img src="docs/media/web-ui-brief.png" alt="Triage Brief for Cal in the Web UI, showing the Tier 3 badge, Green, Amber, Red, Ask Vendor and N/A counts, and the first checks with their cited public sources" width="100%">
</p>

<p align="center"><em>The Triage Brief: tier badge and rationale, RAG counts, and each check with its evidence snippet and exact public sources.</em></p>

<p align="center">
  <img src="docs/media/doc-library.png" alt="Pulled Public Documentation Library for Cal, with category tabs, fetch status for each public document, and the Download Document Bundle (ZIP) button" width="100%">
</p>

<p align="center"><em>The Pulled Documentation Library: every fetched public document, grouped by category with its HTTP status, and a ZIP export of the evidence bundle.</em></p>

## Repository layout

```text
supplier-risk-triage-kit/
├── rubric/rubric.json          # Structured rubric and tier rules
├── docs/RUBRIC.md              # Rubric reference and evaluation criteria
├── docs/CLI.md                 # Full command-line reference
├── docs/media/                 # Banner, demo GIF, and screenshots
├── benchmark/                  # 10-vendor benchmark config and saved briefs
├── src/supplier_triage/        # Collector, evaluator, tiering, renderer, CLI, Web UI
└── tests/                      # Unit and integration tests (unittest)
```

## Licence

Released under the [MIT License](LICENSE).
