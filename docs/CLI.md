# Command-line reference

`srtk` (also installed as `supplier-triage`) has three commands: `triage`, `serve`, and `benchmark`.

```bash
srtk [-h] {triage,benchmark,serve} ...
```

If the package is not installed, run it from the repository root with:

```bash
PYTHONPATH=src python3 -m supplier_triage --help
```

Requires Python 3.10 or later. There are no third-party runtime dependencies. If `pdftotext` (poppler-utils) is installed, it is used for PDF text extraction; otherwise a standard-library fallback is used.

## `srtk triage`

Run a live public-evidence triage for one supplier.

```bash
srtk triage <vendor> [options]
```

`<vendor>` is a vendor name, domain, or public URL, for example `cal.com`. A bare domain is enough; discovery starts from it.

| Option | Purpose |
| :--- | :--- |
| `--name NAME` | Optional display name override. |
| `--use-case TEXT` | Intended business use case, recorded in the brief. |
| `--sensitive-data` | Supplier touches internal or sensitive data (Tier 2 or above). |
| `--autonomous-writes` | Supplier performs autonomous write or agentic actions (Tier 1). |
| `--no-ai` | Mark the AI and agentic checks as N/A (non-AI supplier). |
| `--extra-url URL` | Additional public URL to fetch live (repeatable). |
| `--output-dir DIR` | Directory for rendered briefs (default `output`). |
| `--format FORMAT` | Output formats: `md`, `html`, or `md,html` (default). |
| `--bundle-zip` | Also write a ZIP public evidence pack. |
| `--max-pages N` | Maximum public pages to fetch (default 24). |
| `--timeout SECONDS` | Per-request HTTP timeout (default 6). |
| `--time-budget SECONDS` | Overall scrub time budget (default 20). |
| `--skip-nvd` | Skip the live NVD CVE API lookup. |
| `--skip-tls` | Skip the live TLS/HSTS inspection. |
| `--no-hibp` | Skip the Have I Been Pwned lookup. It is on by default; `--hibp` is still accepted. |
| `--no-render` | Do not use a headless browser for JavaScript-only pages. See [RENDERING.md](RENDERING.md). |
| `--previous-dir DIR` | Compare observations with a prior supplier JSON in a separate directory. |

`srtk <vendor> [options]` is shorthand for `srtk triage <vendor> [options]`.

See [public threat intelligence](THREAT_INTELLIGENCE.md) for sources, limits and examples. Both signals are optional, unscored and included in JSON and Markdown only.

### Examples

```bash
# Tier 1 (Deep Review): sensitive data and autonomous writes
srtk triage openai.com \
  --use-case "Autonomous coding agents connected to internal repositories" \
  --sensitive-data --autonomous-writes --bundle-zip

# Non-AI supplier: AI and agentic checks marked N/A
srtk triage linear.app --use-case "Internal engineering issue tracker" --sensitive-data --no-ai

# Cold run from a bare domain, with an extra public page
srtk triage cal.com --extra-url https://trust.cal.com
```

### Outputs

For a vendor slug such as `cal`, the output directory receives:

- `cal.md` — one-page Triage Brief in Markdown
- `cal.html` — print-friendly Triage Brief in HTML
- `cal.json` — full structured result, including findings, sources, tier rationale, and documents
- `cal-evidence-bundle.zip` — public evidence pack (only with `--bundle-zip`)

The terminal summary line reports the tier, elapsed time, status counts, pages fetched, TLS posture, detected trust or status platforms, and any UK ICO registration found.

## `srtk serve`

Start the local Web UI and document puller.

```bash
srtk serve [--host HOST] [--port PORT] [--benchmark-dir DIR]
```

| Option | Purpose |
| :--- | :--- |
| `--host HOST` | Bind address (default `127.0.0.1`). |
| `--port PORT` | Port number (default `8080`). |
| `--benchmark-dir DIR` | Optional directory of pre-generated benchmark briefs to browse in the UI. |

Open `http://127.0.0.1:8080`. Enter a company name or domain, set the use case and the sensitive-data, autonomous-writes, and AI applicability options, then select **Run triage**. The page shows pages that could not be read, then documents held and documents to request, follow-up questions, every check, and threat signals. The full list of fetched pages is in the Markdown, HTML and ZIP exports.

## `srtk benchmark`

Run live triage across a JSON list of public vendors. Each gets the standard pipeline; `seed_urls`, `nvd_query` and `nvd_product_tokens` in the config are ignored.

```bash
srtk benchmark [--config CONFIG] [--output-dir DIR] [--format FORMAT] [--bundle-zip] \
  [--max-pages N] [--timeout SECONDS] [--time-budget SECONDS] [--skip-nvd] [--skip-tls] [--no-hibp] [--no-render] [--previous-dir DIR]
```

| Option | Purpose |
| :--- | :--- |
| `--config PATH` | Path to the vendor benchmark JSON (repository example: `benchmark/vendors.json`). |
| `--output-dir DIR` | Directory for generated briefs. |
| `--format FORMAT` | Output formats: `md`, `html`, or `md,html`. |
| `--bundle-zip` | Also write ZIP evidence packs per vendor. |
| `--max-pages N` | Maximum public pages per vendor (default 24). |
| `--timeout SECONDS` | Per-request HTTP timeout (default 6). |
| `--time-budget SECONDS` | Per-vendor scrub time budget (default 20). |
| `--skip-nvd` | Skip live NVD CVE API lookups. |
| `--skip-tls` | Skip live TLS/HSTS inspection. |
| `--no-hibp` | Skip the breach catalogue lookup, which otherwise shares one download across the batch. |
| `--no-render` | Do not use a headless browser. |
| `--previous-dir DIR` | Compare with earlier JSON files by vendor slug and URL. |

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Rubric

Tier rules and the evaluation criteria for each check are documented in [RUBRIC.md](RUBRIC.md).
