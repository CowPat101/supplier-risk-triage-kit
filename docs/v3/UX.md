# v3 Reviewer UX & Presentation Specification

This document describes the v3 web reviewer experience (`src/supplier_triage/web/index.html`) and CLI brief renderers (`src/supplier_triage/renderer.py`) for Supplier Risk Triage Kit.

## Design principles

- **Caviar Expressive visual language** — `Plus Jakarta Sans` + `JetBrains Mono` (embedded locally in the web UI), pine green (`#1f6a4c`) on cool grey (`#e9eef2` / `#f5f8fa`), light and dark modes, crisp semantic status pills, and high-signal typography.
- **Zero accordions or pull-down tabs** — every finding, assurance document, threat-intelligence signal, and Ask Vendor item renders inline. No `<details>`, `<summary>`, or `aria-expanded` toggles are used anywhere in the web UI or exported briefs.
- **Minimal text** — display only the facts required to conduct a supplier review. Every positive or risk finding cites its exact public `http(s)` URL; absent or gated evidence surfaces explicitly as **Ask Vendor**.
- **Verified vs Self-Claimed clarity** — provenance tags (`Registry Verified`, `Public PDF`, `Trust Centre Listing`, `Vendor Web Page`, `Missing`) and confidence chips (`High confidence`, `Medium confidence`, `Low confidence`) stay visible side by side so reviewers never conflate vendor marketing claims with registry-backed or primary-document evidence.
- **Experimental visibility** — the header retains a clear `Experimental` badge across desktop and mobile viewports.

## Reviewer workflow (top to bottom)

1. **Assess bar** — enter a public supplier domain/URL and toggle the three scope switches (`AI checks`, `Sensitive data`, `Auto writes`).
2. **Verdict & RAG strip** — review the assigned tier (`Tier 1–3`), auto-escalation flag if triggered, live posture chips (`TLS`, `DMARC`, elapsed time, PDF count), one-click brief exports (`MD`, `HTML`, `ZIP`), and interactive RAG count tiles (`Green`, `Amber`, `Red`, `Ask Vendor`, plus `N/A`).
3. **Ask Vendor pack** — a single, merged action list combining:
   - `Check Gap` items from `follow_up_questions[]` (with check ID, e.g. `C04`).
   - `Gated Doc Request` items from `trust_centre.gated_documents[]` (with document type badge and direct link to the public gate URL).
   - A single **Copy all** button formats the entire merged pack as clean, numbered plain text/Markdown ready to paste into a supplier email.
4. **Assurance Documents** — compact multi-column table on desktop (`> 900 px`) that reflows via CSS into stacked cards on mobile (`<= 900 px`) with zero duplicate DOM:
   - Header displays the detected **Trust Centre** platform badge and link (`trust_centre.platform` / `trust_centre.url`) plus gated count when present.
   - One row per document type showing status chip (`Verified`, `Found`, `Self-Claimed`, `Gated`, `Missing`), issuer, issued/expiry dates, freshness chip (`Current`, `Expiring soon`, `Expired`, `Undated`, `Unknown`), provenance tag, confidence chip, 1-line factual summary, and exact public source link.
5. **Intelligence (Unscored by default)** — threat-intelligence signal rows from `intelligence.signals[]`:
   - Explicitly badged **Unscored by default** so reviewers know these signals inform human judgement without distorting the 18-check rubric score or tier.
   - Each inline row shows signal label, status chip (`Clear`, `Info`, `Watch`, `Alert`, `Ask Vendor`), confidence chip, concise summary, `checked_at` timestamp, and exact public source URL.
   - Falls back cleanly to `breach_history` (retaining visible Have I Been Pwned CC BY 4.0 attribution) when `intelligence` is omitted.
6. **Checks (18 inline rows)** — filterable (`All`, `Gaps`, `Green`, `Amber`, `Red`) inline rows showing check ID, status, evidence summary, verbatim quote, inline Ask Vendor prompt for gaps, provenance chip, **per-finding confidence chip**, policy freshness chip, and exact public source links.
7. **Documentation Library** — category-filterable list of every public page and PDF fetched during the run, with file-kind badges (`PDF`, `HTML`, `JSON`, `TXT`), HTTP status, and exact URLs.

## Shared v3 JSON contract

Both the web UI and `renderer.py` read these optional top-level fields on `TriageResult` (and optional per-finding `confidence`), degrading cleanly when any field is omitted:

| Field | Shape | Empty / omitted fallback |
| :--- | :--- | :--- |
| `assurance_documents` | `list[dict]` (`type`, `label`, `title`, `status`, `issuer`, `identifier`, `issued`, `expires`, `freshness`, `url`, `gated`, `provenance`, `summary`, `confidence`) | Renders a clean Ask Vendor empty state in web UI and briefs. |
| `trust_centre` | `dict` (`platform`, `url`, `gated_documents: [{title, type, url, ask_question}]`) | Omits Trust Centre badge; Ask Vendor pack shows check gaps only. |
| `intelligence` | `dict` (`score_mode: "unscored_by_default"`, `checked_at`, `signals: [{id, label, status, summary, url, checked_at, confidence, details}]`) | Falls back to `breach_history` if present; otherwise renders an unscored Ask Vendor empty state (Markdown omits the section if `breach_history` and `snapshot_diff` are also absent, preserving v2 CLI compatibility). |
| `findings[].confidence` | `"high" \| "medium" \| "low"` (optional) | Derived cleanly from `provenance` (`Verified Primary` / `Registry Verified` → `high`; `Stated Policy` / `Public PDF` → `medium`; `Self-Claimed` / `Trust Centre Listing` / `Vendor Web Page` / `Ask Vendor` → `low`; omitted for `N/A`). |

## CLI renderer alignment

`render_markdown(result)` and `render_html(result)` in `src/supplier_triage/renderer.py` mirror the web reviewer layout:

- **Assurance Documents** table + Trust Centre link.
- **Intelligence** table labelled **Unscored by default** (with `breach_history` and `snapshot_diff` fallback).
- **Per-finding confidence** chip/tag on every active check row.
- **Merged Ask Vendor pack** tagging each numbered item as `Check Gap` or `Gated Doc Request` with exact gate URLs.
- All rendered links validate that the scheme is `http` or `https` and escape dynamic content safely.
