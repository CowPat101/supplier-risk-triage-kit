"""Triage Brief renderers (Markdown, self-contained HTML) and ZIP evidence bundler."""

from __future__ import annotations

import html
import io
import json
import re
import urllib.parse
import zipfile

from .models import DOCUMENT_CATEGORIES, FetchedDocument, TriageResult


STATUS_LABELS = {
    "GREEN": "GREEN",
    "AMBER": "AMBER",
    "RED": "RED",
    "ASK_VENDOR": "Ask Vendor",
    "N/A": "N/A",
}


def _short_link_label(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc.removeprefix("www.")
    path = parsed.path.rstrip("/")
    if not path or path == "/":
        return host
    if len(path) > 36:
        path = path[:33] + "…"
    return f"{host}{path}"


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _tls_summary_line(result: TriageResult) -> str:
    tls = result.tls_posture or {}
    if not tls or not tls.get("tls_version"):
        return "Not inspected"
    parts = [str(tls["tls_version"])]
    if tls.get("cert_issuer"):
        parts.append(f"Issuer: {tls['cert_issuer']}")
    if tls.get("cert_not_after"):
        days = tls.get("cert_days_remaining")
        d_txt = f" ({days}d)" if isinstance(days, int) else ""
        parts.append(f"Expires: {tls['cert_not_after']}{d_txt}")
    parts.append("HSTS: Yes" if tls.get("hsts_present") else "HSTS: No")
    if tls.get("http_to_https_redirect") is True:
        parts.append("HTTP→HTTPS: Yes")
    elif tls.get("http_to_https_redirect") is False:
        parts.append("HTTP→HTTPS: No")
    return " · ".join(parts)

def _dns_summary_line(result: TriageResult) -> str:
    dns = result.dns_posture or {}
    if not dns:
        return ""
    parts = [
        f"DMARC: {dns.get('dmarc_policy', 'unknown')}",
        f"SPF: {dns.get('spf_policy', 'unknown')}",
        f"CAA: {'Yes' if dns.get('caa_present') else 'No'}",
    ]
    sigs = dns.get("txt_signals") or []
    if sigs:
        parts.append("DNS TXT signals (indicative): " + ", ".join(sigs[:5]))
    return " · ".join(parts)


def _intelligence_lines(result: TriageResult) -> list[str]:
    lines = []
    history = result.breach_history
    if history:
        source = (
            f"[Have I Been Pwned]({history['provider_url']}) · "
            f"[catalogue]({history['source_url']}) · [CC BY 4.0]({history['licence_url']})"
        )
        if history["matches"]:
            dates = ", ".join(record["breach_date"] for record in history["matches"])
            message = (
                f"**Review** — verified catalogue records for `{history['domain']}` ({dates}). "
                "Confirm ownership at the time, impact and remediation with the supplier."
            )
        else:
            reason = {
                "no_verified_match": "No eligible exact domain match. This cannot rule out incidents.",
                "invalid_domain": "No usable supplier domain.",
                "unavailable": "Catalogue unavailable or unreadable.",
            }[history["reason"]]
            message = f"**Ask Vendor** — {reason} Request incident history and remediation details."
        lines.extend([f"**Breach history** ({source})", "", message, ""])
    diff = result.snapshot_diff
    if diff:
        if not diff["comparisons"]:
            lines.extend(["**Snapshot comparison** — **Ask Vendor**. No comparable earlier evidence.", ""])
        else:
            lines.extend([
                f"**Since {diff['previous_at_london']}** — {diff['change_count']} of "
                f"{len(diff['comparisons'])} comparable observations changed.",
                "",
            ])
            for row in diff["comparisons"]:
                source = f"[{row['field']}](<{row['source_url']}>)"
                if row["changed"]:
                    lines.append(f"- {source} changed from `{row['before']}` to `{row['after']}`.")
                else:
                    lines.append(f"- {source} remained `{row['after']}`.")
            if diff["ask_vendor"]:
                lines.append("- **Ask Vendor** — incomplete coverage for " + ", ".join(diff["ask_vendor"]) + ".")
            lines.append("")
    return ["## Public intelligence (unscored)", "", *lines] if lines else []


def render_markdown(result: TriageResult) -> str:
    """Render an executive-ready one-page Triage Brief in UK English Markdown."""
    counts = result.status_counts()
    fcounts = result.fetch_counts()
    platforms = result.detected_platforms()

    lines: list[str] = [
        f"# Supplier Risk Triage Brief — {result.vendor_name}",
        "",
        f"**Tier:** **{result.tier.label}** | "
        f"**Primary URL:** [{result.vendor_url}]({result.vendor_url}) | "
        f"**Assessed:** {result.generated_at_london} ({result.elapsed_seconds:.1f}s)",
        "",
        f"**Use case:** {result.use_case}  ",
        f"**Context flags:** Sensitive data: `{'Yes' if result.sensitive_data else 'No'}` · "
        f"Autonomous writes: `{'Yes' if result.autonomous_writes else 'No'}` · "
        f"AI/Agentic scope: `{'Applicable' if result.ai_applicable else 'N/A (--no-ai)'}`  ",
        f"**Live TLS/HTTPS posture:** {_tls_summary_line(result)}",
    ]
    if platforms:
        plat_links = " · ".join(
            f"**{p['platform']}** ([{_short_link_label(p['url'])}]({p['url']}), `{p['outcome']}`)"
            for p in platforms
        )
        lines.append(f"**Detected Trust / Status Platforms:** {plat_links}")
    if result.uk_ico_registrations:
        ico_links = " · ".join(
            f"**{r['reference']}** ([ICO Register]({r['register_url']}), cited on [{_short_link_label(r['found_on_url'])}]({r['found_on_url']}))"
            for r in result.uk_ico_registrations
        )
        lines.append(f"**UK ICO Registration(s):** {ico_links}")
    dns_line = _dns_summary_line(result)
    if dns_line:
        lines.append(f"**Live DNS / Email posture:** {dns_line}")
    if result.ct_subdomains:
        src_lbl = f" via {result.ct_source}" if result.ct_source else ""
        lines.append(
            f"**CT-discovered subdomains ({len(result.ct_subdomains)}{src_lbl}):** "
            + ", ".join(f"`{h}`" for h in result.ct_subdomains[:6])
        )
    if result.statuspage_info:
        sp = result.statuspage_info
        lines.append(
            f"**Live Statuspage API:** {sp.get('description') or sp.get('indicator')} · "
            f"{sp.get('component_count', 0)} components · "
            f"{sp.get('incidents_last_90d', 0)} incident(s) in last 90d "
            f"([API JSON]({sp.get('api_url', '')}))"
        )
    if result.companies_house_entities:
        ch_links = " · ".join(
            f"**{e['company_name'] or e['company_number']}** (`{e['company_status'] or 'Verified'}`, "
            f"[Companies House]({e['companies_house_url']}))"
            for e in result.companies_house_entities
        )
        lines.append(f"**UK Companies House Entity:** {ch_links}")
    named_sp = (result.named_subprocessors or {}).get("all") or []
    if named_sp:
        ai_names = [x["name"] for x in (result.named_subprocessors or {}).get("ai") or []]
        all_names = [x["name"] for x in named_sp]
        ai_part = f" (AI/LLM: {', '.join(ai_names[:4])})" if ai_names else ""
        lines.append(
            f"**Named Subprocessors ({len(all_names)}):** {', '.join(all_names[:8])}"
            + ("…" if len(all_names) > 8 else "")
            + ai_part
        )
    stale_policies = [p for p in (result.policy_freshness or []) if p.get("stale")]
    if stale_policies:
        st_txt = "; ".join(
            f"{p['title'][:40]} (updated {p['date_iso']}, {p['age_months']}m ago)"
            for p in stale_policies[:3]
        )
        lines.append(f"**Policy Freshness Warning (>24m):** {st_txt}")
    lines.extend(
        [
            "",
            f"> **Tiering rationale:** {result.tier.rationale}  ",
            f"> **Recommended action:** {result.tier.review_action}",
            "",
            "## Executive Summary",
            "",
            f"| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |",
            f"| :---: | :---: | :---: | :---: | :---: | :---: |",
            f"| **{counts['GREEN']}** | **{counts['AMBER']}** | **{counts['RED']}** | **{counts['ASK_VENDOR']}** | **{counts['N/A']}** | "
            f"**{fcounts['ok']} ok** / {fcounts['blocked']} blocked / {fcounts['js_shell']} JS-shell / {fcounts['pdf']} PDF ({fcounts['total']} total) |",
            "",
            "> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*",
            "",
            *_intelligence_lines(result),
            "## Assessment Breakdown (18 Checks)",
            "",
        ]
    )

    # Group findings cleanly
    groups_order: list[str] = []
    for f in result.findings:
        if f.group not in groups_order:
            groups_order.append(f.group)

    for grp in groups_order:
        lines.append(f"### {grp}")
        lines.append("")
        lines.append("| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |")
        lines.append("| :--- | :--- | :---: | :--- | :--- |")
        for f in result.findings:
            if f.group != grp:
                continue
            badge = STATUS_LABELS.get(f.status, f.status)
            summary_cell = _md_escape(f.summary)
            meta_bits: list[str] = []
            if f.provenance and f.provenance not in ("Ask Vendor", "N/A"):
                meta_bits.append(f"`{f.provenance}`")
            if f.freshness_note:
                meta_bits.append(_md_escape(f.freshness_note))
            if meta_bits:
                summary_cell += " <br>" + " · ".join(meta_bits)
            if f.evidence_snippet:
                summary_cell += f' <br>*"`{_md_escape(f.evidence_snippet)}`"*'
            if f.source_urls:
                src_links = " · ".join(
                    f"[{_md_escape(_short_link_label(u))}]({u})" for u in f.source_urls
                )
            else:
                src_links = "—"
            lines.append(
                f"| `{f.check_id}` | **{_md_escape(f.name)}** | **{badge}** | {summary_cell} | {src_links} |"
            )
        lines.append("")

    # Targeted follow-up questions
    lines.append("## Targeted Follow-Up Questions (Prioritised)")
    lines.append("")
    for idx, q in enumerate(result.follow_up_questions, start=1):
        badge = STATUS_LABELS.get(q.status, q.status)
        lines.append(
            f"{idx}. **[{q.check_id} — {q.check_name} | {badge}]** {q.question}"
        )
    lines.append("")

    # Pulled Documentation Library & Fetch Log
    lines.append("## Pulled Public Documentation & Fetch Log")
    lines.append("")
    lines.append(f"All fetches executed live at **{result.generated_at_london}** using polite public HTTP requests.")
    lines.append("")
    lines.append("| Category | Platform | Outcome | HTTP | Chars / Type | Exact Public URL | Note |")
    lines.append("| :--- | :--- | :---: | :---: | :---: | :--- | :--- |")
    for d in result.documents:
        http_str = str(d.http_status) if d.http_status is not None else "—"
        url_display = d.final_url or d.requested_url
        size_col = (
            f"PDF ({d.pdf_metadata.get('size_bytes', 0):,} B)"
            if d.is_pdf
            else f"{d.char_count:,}"
        )
        plat_col = _md_escape(d.platform_tag) if d.platform_tag else "—"
        lines.append(
            f"| {_md_escape(d.category)} | {plat_col} | `{d.outcome}` | {http_str} | {size_col} | "
            f"[{_md_escape(_short_link_label(url_display))}]({url_display}) | {_md_escape(d.note)} |"
        )
    lines.append("")
    lines.append("---")
    lines.append(
        f"*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v{result.rubric_version}) · "
        f"{result.generated_at_london} · Public vendor evidence only.*"
    )
    return "\n".join(lines) + "\n"


def _status_css_class(status: str) -> str:
    return {
        "GREEN": "badge-green",
        "AMBER": "badge-amber",
        "RED": "badge-red",
        "ASK_VENDOR": "badge-ask",
        "N/A": "badge-na",
    }.get(status, "badge-ask")


def _outcome_css_class(outcome: str) -> str:
    return {
        "ok": "badge-green",
        "blocked": "badge-red",
        "js_shell": "badge-amber",
        "http_error": "badge-na",
        "timeout": "badge-amber",
        "error": "badge-na",
    }.get(outcome, "badge-na")


def _intelligence_html(result: TriageResult) -> str:
    """Experimental: unscored public intelligence block for the HTML brief."""
    history = result.breach_history
    if not history:
        return ""
    esc = html.escape
    links = (
        f'<a href="{esc(history["provider_url"])}">Have I Been Pwned</a> · '
        f'<a href="{esc(history["source_url"])}">catalogue</a> · '
        f'<a href="{esc(history["licence_url"])}">CC BY 4.0</a>'
    )
    if history.get("matches"):
        items = "".join(
            f'<li>{esc(m["name"])} — breach date {esc(m["breach_date"])} '
            f'(<a href="{esc(m["source_url"])}">source</a>)</li>'
            for m in history["matches"]
        )
        body = (
            f'<p><strong>Review</strong> — verified catalogue records for <code>{esc(history["domain"])}</code>. '
            "Confirm ownership at the time, impact and remediation with the supplier.</p>"
            f"<ul>{items}</ul>"
        )
    else:
        reason = {
            "no_verified_match": "No eligible exact domain match. This cannot rule out incidents.",
            "invalid_domain": "No usable supplier domain.",
            "unavailable": "Catalogue unavailable or unreadable.",
        }.get(history.get("reason", ""), "No breach history available.")
        body = f"<p><strong>Ask Vendor</strong> — {esc(reason)} Request incident history and remediation details.</p>"
    return (
        "<h2>Intelligence (unscored, experimental)</h2>"
        f"<p><strong>Breach history</strong> ({links})</p>{body}"
        "<p><em>Snapshot comparison against earlier runs is CLI-only (<code>--previous-dir</code>); "
        "the hosted web app is stateless and keeps no earlier runs.</em></p>"
    )


def render_html(result: TriageResult) -> str:
    """Render a self-contained, print-friendly executive one-page HTML Triage Brief."""
    counts = result.status_counts()
    fcounts = result.fetch_counts()
    esc = html.escape

    tier_cls = {1: "tier-1", 2: "tier-2", 3: "tier-3"}.get(result.tier.level, "tier-2")

    groups_order: list[str] = []
    for f in result.findings:
        if f.group not in groups_order:
            groups_order.append(f.group)

    table_sections: list[str] = []
    for grp in groups_order:
        rows: list[str] = []
        for f in result.findings:
            if f.group != grp:
                continue
            badge_label = STATUS_LABELS.get(f.status, f.status)
            badge_cls = _status_css_class(f.status)
            meta_html = ""
            meta_parts: list[str] = []
            if f.provenance and f.provenance not in ("Ask Vendor", "N/A"):
                meta_parts.append(f'<span class="badge badge-na">{esc(f.provenance)}</span>')
            if f.freshness_note:
                meta_parts.append(f'<span class="muted">{esc(f.freshness_note)}</span>')
            if meta_parts:
                meta_html = f'<div style="margin-top:4px;font-size:11px">{" ".join(meta_parts)}</div>'
            snippet_html = meta_html
            if f.evidence_snippet:
                snippet_html += f'<div class="snippet">“{esc(f.evidence_snippet)}”</div>'
            if f.source_urls:
                links = "".join(
                    f'<a class="src-link" href="{esc(u)}" target="_blank" rel="noopener noreferrer">'
                    f"{esc(_short_link_label(u))}</a>"
                    for u in f.source_urls
                )
            else:
                links = '<span class="muted">—</span>'
            rows.append(
                "<tr>"
                f'<td class="col-id"><code>{esc(f.check_id)}</code></td>'
                f'<td class="col-name"><strong>{esc(f.name)}</strong></td>'
                f'<td class="col-status"><span class="badge {badge_cls}">{esc(badge_label)}</span></td>'
                f'<td class="col-ev"><div>{esc(f.summary)}</div>{snippet_html}</td>'
                f'<td class="col-src">{links}</td>'
                "</tr>"
            )
        table_sections.append(
            f'<h3 class="group-heading">{esc(grp)}</h3>'
            '<div class="table-wrap"><table>'
            "<thead><tr>"
            '<th style="width:6%">ID</th>'
            '<th style="width:20%">Check</th>'
            '<th style="width:11%">Status</th>'
            '<th style="width:41%">Evidence Summary &amp; Snippet</th>'
            '<th style="width:22%">Exact Public Source(s)</th>'
            "</tr></thead>"
            f"<tbody>{''.join(rows)}</tbody>"
            "</table></div>"
        )

    q_items = "".join(
        "<li>"
        f'<span class="badge {_status_css_class(q.status)}">{esc(STATUS_LABELS.get(q.status, q.status))}</span> '
        f'<strong>{esc(q.check_id)} ({esc(q.check_name)}):</strong> {esc(q.question)}'
        "</li>"
        for q in result.follow_up_questions
    )

    def _size_label(doc: FetchedDocument) -> str:
        if doc.is_pdf:
            size_b = doc.pdf_metadata.get("size_bytes", 0)
            return f"PDF ({size_b:,} B)"
        return f"{doc.char_count:,}"

    fetch_rows = "".join(
        "<tr>"
        f"<td>{esc(d.category)}</td>"
        f"<td>{f'<span class=\"badge badge-ask\">{esc(d.platform_tag)}</span>' if d.platform_tag else '<span class=\"muted\">—</span>'}</td>"
        f'<td><span class="badge {_outcome_css_class(d.outcome)}">{esc(d.outcome)}</span></td>'
        f"<td>{esc(str(d.http_status) if d.http_status is not None else '—')}</td>"
        f"<td>{esc(_size_label(d))}</td>"
        f'<td><a class="src-link" href="{esc(d.final_url or d.requested_url)}" target="_blank" rel="noopener noreferrer">'
        f"{esc(_short_link_label(d.final_url or d.requested_url))}</a></td>"
        f"<td>{esc(d.note)}</td>"
        "</tr>"
        for d in result.documents
    )

    platforms = result.detected_platforms()
    platforms_html = ""
    if platforms:
        plat_chips = " ".join(
            f'<a class="src-link" href="{esc(p["url"])}" target="_blank" rel="noopener noreferrer">'
            f'<span class="badge badge-ask">{esc(p["platform"])} ({esc(p["outcome"])})</span></a>'
            for p in platforms
        )
        platforms_html = f'<div style="margin-top:6px;"><strong>Detected Trust / Status Platforms:</strong> {plat_chips}</div>'
    ico_html = ""
    if result.uk_ico_registrations:
        ico_chips = " ".join(
            f'<a class="src-link" href="{esc(r["register_url"])}" target="_blank" rel="noopener noreferrer">'
            f'<span class="badge badge-green">ICO {esc(r["reference"])}</span></a>'
            for r in result.uk_ico_registrations
        )
        ico_html = f'<div style="margin-top:6px;"><strong>UK ICO Registration(s):</strong> {ico_chips}</div>'
    tls_line = _tls_summary_line(result)

    return f"""<!DOCTYPE html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Supplier Risk Triage Brief — {esc(result.vendor_name)}</title>
<style>
  :root {{
    --bg: #f8fafc;
    --card: #ffffff;
    --ink: #0f172a;
    --muted: #475569;
    --border: #e2e8f0;
    --accent: #1d4ed8;
    --green-bg: #dcfce7; --green-ink: #166534;
    --amber-bg: #fef3c7; --amber-ink: #92400e;
    --red-bg: #fee2e2; --red-ink: #991b1b;
    --ask-bg: #e0e7ff; --ask-ink: #3730a3;
    --na-bg: #f1f5f9; --na-ink: #475569;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px 16px; background: var(--bg); color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Arial, sans-serif;
    line-height: 1.45; font-size: 14px;
  }}
  .page {{
    max-width: 1120px; margin: 0 auto; background: var(--card);
    border: 1px solid var(--border); border-radius: 12px; padding: 28px 32px;
    box-shadow: 0 2px 10px rgba(15, 23, 42, 0.04);
  }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
    gap: 16px; border-bottom: 2px solid var(--border); padding-bottom: 16px; margin-bottom: 18px;
  }}
  h1 {{ margin: 0 0 6px; font-size: 22px; letter-spacing: -0.01em; }}
  .meta {{ color: var(--muted); font-size: 13px; }}
  .meta a {{ color: var(--accent); text-decoration: none; }}
  .meta a:hover {{ text-decoration: underline; }}
  .tier-pill {{
    padding: 8px 14px; border-radius: 8px; font-weight: 700; font-size: 14px; white-space: nowrap;
  }}
  .tier-1 {{ background: var(--red-bg); color: var(--red-ink); border: 1px solid #fecaca; }}
  .tier-2 {{ background: var(--amber-bg); color: var(--amber-ink); border: 1px solid #fde68a; }}
  .tier-3 {{ background: var(--green-bg); color: var(--green-ink); border: 1px solid #bbf7d0; }}
  .callout {{
    background: #f8fafc; border-left: 4px solid var(--accent); padding: 12px 14px;
    border-radius: 6px; margin-bottom: 18px; font-size: 13px;
  }}
  .summary-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
    gap: 10px; margin-bottom: 20px;
  }}
  .stat-card {{
    border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; text-align: center;
  }}
  .stat-val {{ font-size: 22px; font-weight: 700; line-height: 1.2; }}
  .stat-lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
  h2 {{ font-size: 16px; margin: 22px 0 10px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
  .group-heading {{ font-size: 14px; margin: 16px 0 8px; color: #1e293b; }}
  .table-wrap {{ overflow-x: auto; margin-bottom: 14px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ border: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; font-size: 12px; color: #334155; }}
  .badge {{
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 11px; font-weight: 700; white-space: nowrap;
  }}
  .badge-green {{ background: var(--green-bg); color: var(--green-ink); }}
  .badge-amber {{ background: var(--amber-bg); color: var(--amber-ink); }}
  .badge-red {{ background: var(--red-bg); color: var(--red-ink); }}
  .badge-ask {{ background: var(--ask-bg); color: var(--ask-ink); }}
  .badge-na {{ background: var(--na-bg); color: var(--na-ink); }}
  .snippet {{
    margin-top: 5px; font-size: 12px; color: var(--muted); font-style: italic;
    background: #f8fafc; padding: 5px 8px; border-radius: 4px; border-left: 2px solid #cbd5e1;
  }}
  .src-link {{
    display: inline-block; color: var(--accent); text-decoration: none;
    font-size: 12px; margin-right: 8px; word-break: break-all;
  }}
  .src-link:hover {{ text-decoration: underline; }}
  .muted {{ color: var(--muted); }}
  .questions {{ padding-left: 20px; margin: 8px 0 18px; }}
  .questions li {{ margin-bottom: 8px; }}
  footer {{
    margin-top: 22px; padding-top: 12px; border-top: 1px solid var(--border);
    color: var(--muted); font-size: 12px; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
  }}
  @media print {{
    body {{ background: #fff; padding: 0; font-size: 11px; }}
    .page {{ box-shadow: none; border: none; padding: 0; max-width: 100%; }}
    a {{ color: #1d4ed8; }}
    .group-heading {{ page-break-after: avoid; }}
    tr {{ page-break-inside: avoid; }}
  }}
</style>
</head>
<body>
<div class="page">
  <header>
    <div>
      <h1>Supplier Risk Triage Brief — {esc(result.vendor_name)}</h1>
      <div class="meta">
        Primary URL: <a href="{esc(result.vendor_url)}" target="_blank" rel="noopener noreferrer">{esc(result.vendor_url)}</a>
        &nbsp;·&nbsp; Use case: <strong>{esc(result.use_case)}</strong>
        &nbsp;·&nbsp; Assessed: {esc(result.generated_at_london)} ({result.elapsed_seconds:.1f}s)
      </div>
      <div class="meta" style="margin-top:4px;">
        Sensitive data: <strong>{'Yes' if result.sensitive_data else 'No'}</strong> ·
        Autonomous writes: <strong>{'Yes' if result.autonomous_writes else 'No'}</strong> ·
        AI/Agentic scope: <strong>{'Applicable' if result.ai_applicable else 'N/A (--no-ai)'}</strong>
      </div>
    </div>
    <div class="tier-pill {tier_cls}">{esc(result.tier.label)}</div>
  </header>

  <div class="callout">
    <strong>Tiering rationale:</strong> {esc(result.tier.rationale)}<br>
    <strong>Recommended action:</strong> {esc(result.tier.review_action)}<br>
    <strong>Live TLS / HTTPS posture:</strong> {esc(tls_line)}
    {platforms_html}
    {ico_html}
  </div>

  <div class="summary-grid">
    <div class="stat-card"><div class="stat-val" style="color:var(--green-ink)">{counts['GREEN']}</div><div class="stat-lbl">Green</div></div>
    <div class="stat-card"><div class="stat-val" style="color:var(--amber-ink)">{counts['AMBER']}</div><div class="stat-lbl">Amber</div></div>
    <div class="stat-card"><div class="stat-val" style="color:var(--red-ink)">{counts['RED']}</div><div class="stat-lbl">Red</div></div>
    <div class="stat-card"><div class="stat-val" style="color:var(--ask-ink)">{counts['ASK_VENDOR']}</div><div class="stat-lbl">Ask Vendor</div></div>
    <div class="stat-card"><div class="stat-val" style="color:var(--na-ink)">{counts['N/A']}</div><div class="stat-lbl">N/A</div></div>
    <div class="stat-card"><div class="stat-val">{fcounts['ok']}/{fcounts['total']}</div><div class="stat-lbl">Pages OK ({fcounts['blocked']} blk · {fcounts['js_shell']} JS)</div></div>
  </div>

  {_intelligence_html(result)}
  <h2>Assessment Breakdown (18 Checks)</h2>
  {''.join(table_sections)}

  <h2>Targeted Follow-Up Questions (Prioritised)</h2>
  <ol class="questions">
    {q_items}
  </ol>

  <h2>Pulled Public Documentation &amp; Fetch Log</h2>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Category</th>
          <th>Platform</th>
          <th>Outcome</th>
          <th>HTTP</th>
          <th>Chars / Size</th>
          <th>Exact Public URL</th>
          <th>Note</th>
        </tr>
      </thead>
      <tbody>
        {fetch_rows}
      </tbody>
    </table>
  </div>

  <footer>
    <span>100% public vendor evidence only · Zero confidential or fabricated data</span>
    <span>Rubric v{esc(result.rubric_version)} · {esc(result.generated_at_london)}</span>
  </footer>
</div>
</body>
</html>
"""


def _safe_filename(idx: int, doc: FetchedDocument, ext: str) -> str:
    parsed = urllib.parse.urlparse(doc.final_url or doc.requested_url)
    base = re.sub(r"[^a-z0-9]+", "-", f"{parsed.netloc}{parsed.path}".lower()).strip("-")
    base = base[:60] or f"doc-{idx}"
    return f"{idx:02d}-{base}.{ext}"


def build_document_bundle_zip(result: TriageResult) -> bytes:
    """Create a downloadable ZIP evidence pack with briefs, manifest, and pulled public docs."""
    buf = io.BytesIO()
    md_text = render_markdown(result)
    html_text = render_html(result)
    manifest = result.to_dict(include_preview=True)
    manifest["bundle_contents"] = {
        "categories": list(DOCUMENT_CATEGORIES),
        "files": [],
    }

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{result.vendor_slug}-triage-brief.md", md_text)
        zf.writestr(f"{result.vendor_slug}-triage-brief.html", html_text)

        for idx, doc in enumerate(result.documents, start=1):
            if doc.outcome != "ok":
                continue
            if doc.is_pdf and doc.raw_bytes:
                fname = f"evidence/{_safe_filename(idx, doc, 'pdf')}"
                zf.writestr(fname, doc.raw_bytes)
                manifest["bundle_contents"]["files"].append(
                    {"file": fname, "url": doc.final_url, "category": doc.category, "type": "pdf"}
                )
            elif "application/json" in doc.content_type.lower() and doc.raw_bytes:
                fname = f"evidence/{_safe_filename(idx, doc, 'json')}"
                zf.writestr(fname, doc.raw_bytes)
                manifest["bundle_contents"]["files"].append(
                    {"file": fname, "url": doc.final_url, "category": doc.category, "type": "json"}
                )
            elif doc.extracted_text:
                fname = f"evidence/{_safe_filename(idx, doc, 'txt')}"
                header = (
                    f"URL: {doc.final_url}\n"
                    f"Category: {doc.category}\n"
                    f"Title: {doc.title}\n"
                    f"Fetched: {doc.fetched_at_london}\n"
                    f"{'=' * 72}\n\n"
                )
                zf.writestr(fname, header + doc.extracted_text)
                manifest["bundle_contents"]["files"].append(
                    {"file": fname, "url": doc.final_url, "category": doc.category, "type": "text"}
                )

        zf.writestr("manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False))

    return buf.getvalue()
