# v3 Reviewer UX

This document describes the v3 web reviewer experience (`src/supplier_triage/web/index.html`) and the brief renderers (`src/supplier_triage/renderer.py`).

## Design principles

- **Caviar Expressive visual language**: `Plus Jakarta Sans` and `JetBrains Mono` (embedded in the page), pine green (`#1f6a4c`) on cool grey, light and dark modes.
- **No accordions or pull-down tabs**: everything renders inline. No `<details>`, `<summary>` or `aria-expanded` toggles are used in the web UI or exported briefs.
- **Minimal text**: show what is held and what to ask for. Every finding links to its public `http(s)` source, and gaps are marked **Ask Vendor**.
- **Phone first**: on narrow screens the page has no sideways scrolling and touch targets are at least 44px.

## Reviewer workflow

1. **Assess bar**: enter a supplier domain and set the three switches (`AI checks`, `Sensitive data`, `Auto writes`).
2. **Verdict**: tier, auto-escalation flag, elapsed time and the `MD`, `HTML` and `ZIP` exports.
3. **Could not read**: pages and trust centres that were not read, with the reason, a link, and a link to the platform's terms where relevant. Stages skipped for time are named here.
4. **RAG strip**: counts for Green, Amber, Red, Ask Vendor and N/A.
5. **Documents**: grouped as Public documents, Request access (with one **Copy request** button) and Vendor claims. Rows show issuer, identifier, dates and scope where known, and expired certificates are marked expired. Types not found are listed on one line.
6. **Ask Vendor**: numbered follow-up questions with a **Copy all** button.
7. **Checks**: all 22 checks inline, filterable by All, Gaps, Green, Amber and Red.
8. **Intelligence**: unscored threat signals with status, confidence and source, keeping the Have I Been Pwned CC BY 4.0 attribution.

On a phone the order is verdict, Could not read, Documents, Ask Vendor, RAG strip, Checks, Intelligence.

## JSON contract

| Field | Contents |
| :--- | :--- |
| `assurance_documents` | One row per document: `type`, `label`, `title`, `status`, `issuer`, `identifier`, `scope`, `issued`, `expires`, `period`, `freshness`, `url`, `gated`, `provenance`, `summary`. States are described in [ASSURANCE.md](../ASSURANCE.md). |
| `trust_centre` | `platform`, `url`, `status`, `reason`, `gated_documents`, `access_request`, `unread`, `denials`, `skipped`. |
| `intelligence` | `score_mode`, `checked_at` and `signals` (`id`, `label`, `status`, `summary`, `url`, `checked_at`, `confidence`). Falls back to `breach_history` when absent. |

## Exported briefs

`render_markdown(result)` and `render_html(result)` carry the same content in a fuller form: executive summary, Could not read, assurance documents, unscored intelligence, the 22 checks with confidence, follow-up questions (led by one combined access request where documents are gated) and the full log of fetched pages. Links must use `http` or `https` and dynamic content is escaped.
