"""Command-line interface for the AI & SaaS Supplier Risk Triage Kit (srtk)."""

from __future__ import annotations

import argparse
import os
import json
from pathlib import Path
import sys
from typing import Sequence

from .breaches import BreachCatalogue
from .engine import run_triage
from .models import TriageResult
from .renderer import build_document_bundle_zip, render_html, render_markdown


def _write_outputs(
    result: TriageResult,
    output_dir: Path,
    formats: set[str],
    write_json: bool = True,
    write_bundle: bool = False,
) -> dict[str, str]:
    output_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, str] = {}
    slug = result.vendor_slug

    if "md" in formats:
        md_path = output_dir / f"{slug}.md"
        md_path.write_text(render_markdown(result), encoding="utf-8")
        written["md"] = str(md_path)
    if "html" in formats:
        html_path = output_dir / f"{slug}.html"
        html_path.write_text(render_html(result), encoding="utf-8")
        written["html"] = str(html_path)
    if write_json:
        json_path = output_dir / f"{slug}.json"
        json_path.write_text(
            json.dumps(result.to_dict(include_preview=True), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        written["json"] = str(json_path)
    if write_bundle:
        zip_path = output_dir / f"{slug}-evidence-bundle.zip"
        zip_path.write_bytes(build_document_bundle_zip(result))
        written["zip"] = str(zip_path)
    return written


def _parse_formats(fmt_str: str) -> set[str]:
    parts = {p.strip().lower() for p in fmt_str.split(",") if p.strip()}
    valid = parts & {"md", "html"}
    if not valid:
        raise ValueError(f"Unsupported --format '{fmt_str}'. Choose 'md', 'html', or 'md,html'.")
    return valid


def _cmd_worker(args: argparse.Namespace) -> int:
    from .browser import serve_worker
    serve_worker(args.host, args.port)
    return 0


def _cmd_triage(args: argparse.Namespace) -> int:
    formats = _parse_formats(args.format)
    result = run_triage(
        args.vendor,
        breach_catalogue=BreachCatalogue() if args.hibp else None,
        previous_dir=args.previous_dir,
        vendor_name=args.name,
        use_case=args.use_case,
        sensitive_data=args.sensitive_data,
        autonomous_writes=args.autonomous_writes,
        ai_applicable=not args.no_ai,
        extra_urls=args.extra_url or [],
        max_pages=args.max_pages,
        timeout=args.timeout,
        time_budget=args.time_budget,
        include_nvd=not args.skip_nvd,
        include_tls=not args.skip_tls,
    )

    out_dir = Path(args.output_dir)
    written = _write_outputs(
        result,
        out_dir,
        formats,
        write_json=True,
        write_bundle=args.bundle_zip,
    )
    counts = result.status_counts()
    fcounts = result.fetch_counts()
    tls_v = result.tls_posture.get("tls_version") or "n/a"
    hsts_s = "HSTS" if result.tls_posture.get("hsts_present") else "no-HSTS"
    plats = ", ".join(p["platform"] for p in result.detected_platforms()) or "none"
    ico_refs = ", ".join(r["reference"] for r in result.uk_ico_registrations) or "none"
    esc_tag = " [AUTO-ESCALATED]" if result.tier.auto_escalated else ""
    print(
        f"[{result.vendor_name}] {result.tier.label}{esc_tag} ({result.elapsed_seconds:.1f}s) | "
        f"G:{counts['GREEN']} A:{counts['AMBER']} R:{counts['RED']} "
        f"Ask:{counts['ASK_VENDOR']} N/A:{counts['N/A']} | "
        f"Pages ok:{fcounts['ok']}/{fcounts['total']} (blk:{fcounts['blocked']}, js:{fcounts['js_shell']}, pdf:{fcounts['pdf']}) | "
        f"TLS:{tls_v}/{hsts_s} | ICO:{ico_refs} | Platforms:{plats}"
    )
    for u in (getattr(result, "trust_centre", None) or {}).get("unread", []):
        print(f"  Could not read: {u['title']} <{u['url']}> - {u['reason']}")
    for st in (getattr(result, "trust_centre", None) or {}).get("skipped", []):
        print(f"  Skipped: {st}")
    ls = getattr(result, "lookup_status", None) or {}
    sub_entry = ls.get("subdomains") if isinstance(ls, dict) else None
    if isinstance(sub_entry, dict) and sub_entry.get("detail"):
        print(f"  Subdomain discovery: {sub_entry['detail']}")
    for key in ("dns", "nvd", "enrichment", "intelligence"):
        entry = ls.get(key) if isinstance(ls, dict) else None
        if isinstance(entry, dict) and entry.get("status") == "unavailable" and entry.get("detail"):
            print(f"  Optional lookup: {entry['detail']}")
    for fmt, p in written.items():
        print(f"  -> {fmt}: {p}")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    if not config_path.is_file():
        print(f"Error: benchmark config not found: {config_path}", file=sys.stderr)
        return 2

    formats = _parse_formats(args.format)
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    with config_path.open("r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    vendors = cfg.get("vendors", cfg) if isinstance(cfg, dict) else cfg
    if not isinstance(vendors, list) or not vendors:
        print("Error: benchmark config must contain a non-empty 'vendors' list.", file=sys.stderr)
        return 2

    summary_rows: list[dict[str, object]] = []
    catalogue = BreachCatalogue() if args.hibp else None
    for entry in vendors:
        name = entry["name"]
        url = entry["url"]
        print(f"Running live triage for {name} ({url})...", flush=True)
        result = run_triage(
            url,
            vendor_name=name,
            breach_catalogue=catalogue,
            previous_dir=args.previous_dir,
            use_case=entry.get("use_case", "General business evaluation"),
            sensitive_data=bool(entry.get("sensitive_data", False)),
            autonomous_writes=bool(entry.get("autonomous_writes", False)),
            ai_applicable=bool(entry.get("ai_applicable", True)),
            # No hand-picked seeds or search terms: benchmark suppliers get the same pipeline as any other.
            max_pages=args.max_pages,
            timeout=args.timeout,
            time_budget=args.time_budget,
            include_nvd=not args.skip_nvd,
            include_tls=not args.skip_tls,
        )
        written = _write_outputs(
            result,
            out_dir,
            formats,
            write_json=True,
            write_bundle=args.bundle_zip,
        )
        counts = result.status_counts()
        fcounts = result.fetch_counts()
        print(
            f"  Done ({result.elapsed_seconds:.1f}s): {result.tier.label} | "
            f"G:{counts['GREEN']} A:{counts['AMBER']} R:{counts['RED']} "
            f"Ask:{counts['ASK_VENDOR']} N/A:{counts['N/A']} | "
            f"ok:{fcounts['ok']} blocked:{fcounts['blocked']} js:{fcounts['js_shell']} pdf:{fcounts['pdf']}",
            flush=True,
        )
        summary_rows.append(
            {
                "vendor_name": result.vendor_name,
                "vendor_slug": result.vendor_slug,
                "vendor_url": result.vendor_url,
                "elapsed_seconds": round(result.elapsed_seconds, 2),
                "tier_level": result.tier.level,
                "tier_label": result.tier.label,
                "tls_posture": result.tls_posture,
                "detected_platforms": result.detected_platforms(),
                "status_counts": counts,
                "fetch_counts": fcounts,
                "generated_at_london": result.generated_at_london,
                "outputs": written,
            }
        )

    summary_path = out_dir / "benchmark-summary.json"
    summary_path.write_text(
        json.dumps({"vendors": summary_rows}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"\nBenchmark complete ({len(summary_rows)} vendors). Summary: {summary_path}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    from .server import serve_web_ui

    serve_web_ui(
        host=args.host,
        port=args.port,
        benchmark_dir=Path(args.benchmark_dir) if args.benchmark_dir else None,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="srtk",
        description="AI & SaaS Supplier Risk Triage Kit — 100% public-evidence TPRM & AI assessment.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # triage subcommand
    p_triage = sub.add_parser("triage", help="Run live public-evidence triage for a single supplier.")
    p_triage.add_argument("vendor", help="Vendor name, domain, or public URL (e.g. example.com).")
    p_triage.add_argument("--name", default=None, help="Optional display name override.")
    p_triage.add_argument("--use-case", default="General business evaluation", help="Intended business use case.")
    p_triage.add_argument("--sensitive-data", action="store_true", help="Supplier touches internal or sensitive data.")
    p_triage.add_argument("--autonomous-writes", action="store_true", help="Supplier performs autonomous write/agentic actions.")
    p_triage.add_argument("--no-ai", action="store_true", help="Mark AI & Agentic Controls as N/A (non-AI supplier).")
    p_triage.add_argument("--extra-url", action="append", default=[], help="Additional public URL to fetch live (repeatable).")
    p_triage.add_argument("--output-dir", default="output", help="Directory for rendered briefs (default: output).")
    p_triage.add_argument("--format", default="md,html", help="Output formats: md, html, or md,html (default).")
    p_triage.add_argument("--bundle-zip", action="store_true", help="Also write a ZIP public evidence pack.")
    p_triage.add_argument("--max-pages", type=int, default=24, help="Maximum public pages to fetch (default: 24).")
    p_triage.add_argument("--timeout", type=float, default=6.0, help="Per-request HTTP timeout in seconds (default: 6).")
    p_triage.add_argument("--time-budget", type=float, default=20.0, help="Overall scrub time budget in seconds (default: 20).")
    p_triage.add_argument("--skip-nvd", action="store_true", help="Skip live NVD CVE API lookup.")
    p_triage.add_argument("--skip-tls", action="store_true", help="Skip live TLS/HSTS inspection.")
    p_triage.set_defaults(func=_cmd_triage)

    # benchmark subcommand
    p_bench = sub.add_parser("benchmark", help="Run live triage across a JSON list of public vendors.")
    p_bench.add_argument("--config", default="benchmark/vendors.json", help="Path to vendor benchmark JSON.")
    p_bench.add_argument("--output-dir", default="benchmark/output", help="Directory for generated briefs.")
    p_bench.add_argument("--format", default="md,html", help="Output formats: md, html, or md,html.")
    p_bench.add_argument("--bundle-zip", action="store_true", help="Also write ZIP evidence packs per vendor.")
    p_bench.add_argument("--max-pages", type=int, default=24, help="Max public pages per vendor (default: 24).")
    p_bench.add_argument("--timeout", type=float, default=6.0, help="Per-request HTTP timeout in seconds (default: 6).")
    p_bench.add_argument("--time-budget", type=float, default=20.0, help="Per-vendor scrub time budget in seconds (default: 20).")
    p_bench.add_argument("--skip-nvd", action="store_true", help="Skip live NVD CVE API lookups.")
    p_bench.add_argument("--skip-tls", action="store_true", help="Skip live TLS/HSTS inspection.")
    p_bench.set_defaults(func=_cmd_benchmark)

    for command in (p_triage, p_bench):
        command.add_argument("--hibp", action="store_true", default=True, help="Check the public Have I Been Pwned breach catalogue (on by default).")
        command.add_argument("--no-hibp", dest="hibp", action="store_false", help="Skip the Have I Been Pwned lookup.")
        command.add_argument("--no-render", action="store_true", help="Do not use a headless browser for JavaScript-only pages.")
        command.add_argument("--previous-dir", type=Path, help="Compare with earlier supplier JSON files in this directory.")

    # serve subcommand
    p_serve = sub.add_parser("serve", help="Start the local lightweight TPRM Web UI & document puller.")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    p_serve.add_argument("--port", type=int, default=8080, help="Port number (default: 8080).")
    p_serve.add_argument(
        "--benchmark-dir",
        default="benchmark/output",
        help="Optional directory of pre-generated benchmark briefs to browse in the UI.",
    )
    p_serve.set_defaults(func=_cmd_serve)

    p_worker = sub.add_parser("render-worker", help="Serve headless rendering to another instance. Needs SRTK_RENDER_TOKEN.")
    p_worker.add_argument("--host", default="127.0.0.1")
    p_worker.add_argument("--port", type=int, default=8790)
    p_worker.set_defaults(func=_cmd_worker)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    # Allow shorthand `srtk example.com --sensitive-data` by defaulting to `triage`
    if args_list and args_list[0] not in ("triage", "benchmark", "serve", "render-worker", "-h", "--help"):
        args_list = ["triage", *args_list]
    parser = build_parser()
    args = parser.parse_args(args_list)
    previous = getattr(args, "previous_dir", None)
    if previous is not None and previous.resolve() == Path(args.output_dir).resolve():
        parser.error("--previous-dir must differ from --output-dir to preserve the earlier reports")
    if getattr(args, "no_render", False):
        os.environ["SRTK_RENDER"] = "0"
    return int(args.func(args))
