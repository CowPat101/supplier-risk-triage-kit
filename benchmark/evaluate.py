"""Replay labelled public excerpts with the real srtk grader, without network I/O."""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
from statistics import median
from time import perf_counter

from supplier_triage.collector import ssrf_block_reason
from supplier_triage.evaluator import evaluate_all_checks
from supplier_triage.models import DOCUMENT_CATEGORIES, VALID_STATUSES, FetchedDocument
from supplier_triage.rubric import load_rubric


FIXTURES = Path(__file__).with_name("ground_truth")


def read_case(path, rubric):
    case = json.loads(path.read_text(encoding="utf-8"))
    checks = {c["id"]: c for c in rubric["checks"]}
    if set(case["labels"]) != set(checks) or type(case["ai_applicable"]) is not bool:
        raise ValueError(f"{path}: missing/unknown checks or invalid scope")

    documents, sources = [], {}
    urls = set()
    for page in case["documents"]:
        url = page["url"]
        if (not url.startswith("https://") or ssrf_block_reason(url, resolve=False)
                or url in urls or page["http_status"] != 200
                or page["category"] not in DOCUMENT_CATEGORIES or not page["quotes"]):
            raise ValueError(f"{path}: invalid or duplicate source {url}")
        urls.add(url)
        for key, quote in page["quotes"].items():
            if key in sources or not quote.strip():
                raise ValueError(f"{path}: duplicate or empty quote {key}")
            sources[key] = {"url": url, "quote": quote}
        # Keep excerpts separate. Joining unrelated clauses can manufacture a match.
        text = "\n".join(page["quotes"].values())
        documents.append(FetchedDocument(
            requested_url=url, final_url=url, http_status=page["http_status"], outcome="ok",
            category=page["category"], extracted_text=text, char_count=len(text),
            fetched_at_london=page["fetched_at_london"],
        ))

    for cid, (grade, *refs) in case["labels"].items():
        skipped = bool(checks[cid].get("ai_only")) and not case["ai_applicable"]
        if (grade not in VALID_STATUSES or (grade == "N/A") != skipped
                or (not refs) != skipped or not set(refs) <= sources.keys()):
            raise ValueError(f"{path}: invalid grade, applicability or citation for {cid}")
    return case, documents, sources


def replay(cases, rubric):
    rows = []
    for case, documents, sources in cases:
        # Every check sees every excerpt for this vendor. No label or quote ID enters srtk.
        findings = evaluate_all_checks(rubric, documents, ai_applicable=case["ai_applicable"])
        if Counter(f.check_id for f in findings) != Counter(case["labels"].keys()):
            raise ValueError(f"Missing or duplicate finding for {case['vendor']}")
        for finding in findings:
            expected, *refs = case["labels"][finding.check_id]
            rows.append({
                "vendor": case["vendor"], "check": finding.check_id,
                "expected": expected, "actual": finding.status,
                "reviewed": [sources[key] for key in refs],
                "cited_urls": finding.source_urls,
            })
    return rows


def agreement(rows):
    return {"correct": sum(r["expected"] == r["actual"] for r in rows), "total": len(rows)}


def summarise(rows):
    scored = [r for r in rows if r["expected"] != "N/A"]
    return {
        "applicable": agreement(scored),
        "evidence": agreement([r for r in scored if r["expected"] != "ASK_VENDOR"]),
        "scope": agreement([r for r in rows if r["expected"] == "N/A"]),
        "per_check": {cid: agreement([r for r in scored if r["check"] == cid])
                      for cid in sorted({r["check"] for r in rows})},
        "confusions": dict(Counter(
            f"{r['expected']} -> {r['actual']}" for r in scored if r["actual"] != r["expected"]
        )),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, default=FIXTURES)
    parser.add_argument("--repeat", type=int, default=1, help="time repeated complete replays")
    parser.add_argument("--json", action="store_true", help="include all labels, quotes and URLs")
    parser.add_argument("--errors", action="store_true", help="print disagreements with sources")
    args = parser.parse_args()
    rubric = load_rubric()
    cases = [read_case(path, rubric) for path in sorted(args.fixtures.glob("*.json"))]
    if not cases or args.repeat < 1 or len({c["vendor"] for c, _, _ in cases}) != len(cases):
        parser.error("provide unique vendors and at least one replay")
    times = []
    for _ in range(args.repeat):
        start = perf_counter()
        rows = replay(cases, rubric)
        times.append(perf_counter() - start)

    summary = summarise(rows)
    summary.update(vendors=len(cases), pages=sum(len(d) for _, d, _ in cases),
                   quotes=sum(len(s) for _, _, s in cases), median_seconds=median(times))
    if args.json:
        print(json.dumps({"summary": summary, "rows": rows}, indent=2, ensure_ascii=False))
        return
    print(f"{len(cases)} vendors, {summary['pages']} pages, {summary['quotes']} quotes, "
          f"median {median(times):.4f}s over {args.repeat} replay(s)")
    metrics = {k: summary[k] for k in ("applicable", "evidence", "scope")}
    for key, item in {**metrics, **summary["per_check"]}.items():
        n, total = item["correct"], item["total"]
        percent = f"{n / total:.1%}" if total else "—"
        print(f"{key:12} {n:3}/{total:<3} {percent:>7}")
    for pair, count in summary["confusions"].items():
        print(f"{pair}: {count}")
    if args.errors:
        for row in rows:
            if row["expected"] != row["actual"]:
                urls = dict.fromkeys([s["url"] for s in row["reviewed"]] + row["cited_urls"])
                print(row["vendor"], row["check"], row["expected"], "->", row["actual"], *urls)


if __name__ == "__main__":
    main()
