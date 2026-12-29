<p align="center">
  <img src="docs/media/banner.svg" alt="Supplier Risk Triage Kit — public-evidence third-party and AI supplier risk triage" width="100%">
</p>

<p align="center"><strong>Give it a supplier's domain and it finds that supplier's public security, privacy, and compliance documents, checks them against a third-party risk rubric, and writes a one-page triage brief that cites the exact source for every finding.</strong></p>

<p align="center">
  <img src="docs/media/v3-brief.svg" alt="Web UI result for cal.com: the tier verdict, RAG counts and the list of public documents found" width="100%">
</p>

<p align="center"><em>A live Web UI run on <code>cal.com</code>: the tier, RAG counts and the public documents found.</em></p>

## Project Status

- **Stage:** v3 Shipped
- **Last updated:** 2026-12-29

**Working now**

- The CLI and Web UI triage a supplier from a bare domain, using public documents only, and write a brief that cites the source for each finding.
- Assurance documents are listed as public, available on request, claimed, unreadable or not found, and certificates show their issuer and dates where stated. See [docs/ASSURANCE.md](docs/ASSURANCE.md).
- The Web UI runs locally or on Vercel (<code>api/index.py</code> and <code>vercel.json</code>) and has a phone layout.

**Up next**

- Recognise more agreements and subprocessor lists held inside longer terms.
- Keep tightening attribution so a hosting provider's certificate is not credited to the supplier, and flag every trust centre that cannot be read.

## Why it exists

Before a new supplier is onboarded, someone has to find its trust centre, privacy notice, DPA, subprocessor list, certificates, and status page, then work out what is actually evidenced and what still needs asking. That evidence is scattered across the supplier's own site, hosted documentation portals, and third-party trust centres, and small or little-known suppliers often have no obvious security page at all.

The Supplier Risk Triage Kit (<code>srtk</code>) does that first pass automatically from public sources, so a reviewer starts from a cited brief and a short list of gaps rather than a blank page. It is for security, procurement, and third-party risk reviewers triaging SaaS, AI, and general suppliers.

- **Public evidence only, with exact URLs.** Every Green, Amber, or Red finding cites a public URL fetched live during that run, with a short evidence snippet.
- **Honest gaps.** Anything not publicly stated is marked **Ask Vendor**, and pages that could not be read are listed first with their links. Nothing is guessed.
- **Works on unknown suppliers.** Starting from a bare domain, it discovers governance pages, trust centres, status pages, and linked PDFs, including on small 20–100 person vendors with no dedicated security site.
- **The same pipeline for every supplier.** No supplier has special rules.
- **Light to run.** Python with one dependency, pypdf, a CLI and a lightweight local Web UI.

## How it works

1. **Discover.** From the bare domain, <code>srtk</code> reads the homepage navigation and footer, <code>robots.txt</code>, and <code>sitemap.xml</code>, checks common subdomains such as <code>trust.</code>, <code>security.</code>, <code>status.</code>, and <code>legal.</code> directly via DNS (with wildcard DNS filtering) and the site's TLS certificate names, and follows linked documentation hosts. It recognises hosted trust centres and status platforms (for example Vanta, Drata, SafeBase, Wolfia, Whistic, and Statuspage) even when they render client-side. Centres whose terms bar automated reading are flagged and left unread; see [docs/RENDERING.md](docs/RENDERING.md). If the entry page times out or refuses access, the kit tries the www or apex form and the sitemap, and says plainly when the site refused access.
2. **Collect.** Pages and linked PDFs are fetched in parallel within a time budget. Slots are reserved for the trust centre, legal, DPA, privacy, subprocessor and security pages. PDF text is extracted with pypdf. Where the platform allows it, document lists embedded in trust-centre pages are read with their access flags and JavaScript-only pages are rendered locally ([details](docs/RENDERING.md)). It also checks <code>/.well-known/security.txt</code>, runs a live TLS/HTTPS and HSTS inspection, and queries the public NVD CVE API.
3. **Evaluate and tier.** Each check in the rubric is rated Green, Amber, Red, Ask Vendor, or N/A, with sources ranked for relevance to that check. The certification check is Green only when a current ISO 27001 certificate or SOC 2 Type II report was opened and read; a claim or an expired certificate alone is Amber. The supplier is placed in Tier 1 (Deep Review), Tier 2 (Targeted Review), or Tier 3 (Fast-Track) from the use-case flags, and a Tier 3 result is raised to Tier 2 when public privacy documents show the supplier acts as a data processor or handles special-category data.
4. **Report.** It writes a one-page Triage Brief (Markdown and HTML) with the tier, the RAG breakdown, cited URLs, and 3–5 prioritised follow-up questions. The screen shows what is held and what to request first, with one combined access request. The full list of fetched pages is in the exports and the optional ZIP evidence bundle.

The rubric has 22 checks: 11 core TPRM, security, resilience, and privacy checks, 7 AI and agentic checks that can be marked N/A with <code>--no-ai</code>, and 4 assurance checks for cyber insurance, data loss prevention, penetration testing and incident response. Full criteria are in [docs/RUBRIC.md](docs/RUBRIC.md).

```mermaid
flowchart LR
    A["Bare domain or URL<br/>+ use-case flags"] --> B["Cold-domain discovery<br/>nav/footer, robots.txt, sitemap,<br/>subdomains, trust centres"]
    B --> C["Parallel collector<br/>pages, PDFs, security.txt,<br/>TLS/HSTS, NVD CVEs"]
    C --> D["Rubric evaluator<br/>Green / Amber / Red /<br/>Ask Vendor / N/A"]
    D --> E["Tiering<br/>Tier 1 / 2 / 3<br/>+ privacy-signal escalation"]
    E --> F["Triage Brief<br/>Markdown + HTML"]
    E --> G["Fetched-page list in exports<br/>+ ZIP evidence bundle"]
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
| <code>--no-hibp</code> | Skip the Have I Been Pwned lookup, which is on by default. |
| <code>--no-render</code> | Do not use a headless browser. |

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

| Check | Result |
| :--- | :---: |
| Unit and integration tests | 252/252 passed |
| Grader agreement on labelled excerpts (development set) | 106/109 |
| Evidence links on the same excerpts | 90/93 |

The runs below were measured on 29 December 2026 with the settings the hosted Web UI uses: a cold CLI triage from the bare domain with <code>--no-render</code>, AI checks applicable, no <code>--sensitive-data</code>, no <code>--autonomous-writes</code> and a 20-second time budget. Live sites change, so later runs can differ.

| Run | Time | Tier | Green / Amber / Red / Ask Vendor / N/A | Pages fetched OK | PDFs pulled |
| :--- | :---: | :---: | :---: | :---: | :---: |
| <code>plausible.io</code> | 5.4 s | Tier 2 (auto-escalated) | 7 / 4 / 1 / 10 / 0 | 13 / 15 | 0 |
| <code>buttondown.com</code> | 5.9 s | Tier 2 (auto-escalated) | 8 / 5 / 0 / 9 / 0 | 13 / 13 | 0 |
| <code>cal.com</code> | 13.1 s | Tier 2 (auto-escalated) | 13 / 6 / 0 / 3 / 0 | 27 / 29 | 2 |
| <code>slack.com</code> | 18.5 s | Tier 3 | 10 / 4 / 0 / 8 / 0 | 22 / 29 | 7 |

"Auto-escalated" means the run started as Tier 3 and was raised to Tier 2 because the supplier's public privacy documentation declares a GDPR / UK GDPR Article 28 processor role.

## Visual gallery

<p align="center">
  <img src="docs/media/v3-phone.svg" alt="The same cal.com result on a phone, with documents stacked in one column" width="360">
</p>

<p align="center"><em>The phone layout puts unread pages, documents and questions first.</em></p>

## Repository layout

```text
supplier-risk-triage-kit/
├── rubric/rubric.json          # Structured rubric and tier rules
├── docs/RUBRIC.md              # Rubric reference and evaluation criteria
├── docs/CLI.md                 # Full command-line reference
├── docs/ASSURANCE.md           # How documents are found and labelled
├── docs/RENDERING.md           # Browser rendering and platform terms
├── docs/THREAT_INTELLIGENCE.md # Breach history and change monitoring
├── docs/v3/                    # Reviewer UX and background research
├── docs/media/                 # Banner and screenshots
├── benchmark/                  # Vendor benchmark config, saved briefs and grader tests
├── src/supplier_triage/        # Collector, evaluator, tiering, renderer, CLI, Web UI
└── tests/                      # Unit and integration tests (unittest)
```

## Licence

Released under the [MIT License](LICENSE).
