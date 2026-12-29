# How well does the grader match the labelled excerpts?

> This record describes the grader work of 28 December 2026, before the later document-gathering changes. The current build still scores 106/109 on the development set.

The prototype improved agreement from **75/109 to 106/109** on the eight suppliers used to develop it. On two unseen suppliers, the first run improved from **20/29 to 21/29**. Fixing a deletion timing regression found in that run brought the second set to **22/29**. Only the first comparison on the second set measures performance on unseen examples.

These are reproducible results on short, selected passages. Live discovery, full-page noise, extraction quality and the suppliers’ actual controls are outside this test. The labels reflect one AI-assisted reading of the rubric without independent human review. The small sample does not support a general accuracy estimate.

## Evidence and scoring

The [development set](ground_truth/) covers Buttondown, Cal.com, Linear, Notion, Plausible, Slack, Vercel and Zapier. Its labels were frozen at `5e61c90` before changing the evaluator. The [validation set](validation/) covers Atlassian and Dropbox. Those labels were recorded at `c690e21` after freezing the first prototype at `49d2518` and before scoring those two suppliers. The subsequent C10 change is `0287e01`.

On 28 December 2026, the kit’s guarded `fetch_url` collector retrieved the 92 cited pages. Each of the 163 short quotes was checked as a contiguous substring of the successful HTTP 200 extraction after collapsing whitespace. The fixtures store exact final URLs, fetch times, categories and excerpts. Blocked responses, empty JavaScript shells and failed requests supply no evidence.

- Each label contains the expected grade followed by quote keys local to that vendor. Each key resolves to one quote and its enclosing document URL. The fixture’s scope explains judgement calls.
- All excerpts for one URL are replayed together, one per line. All checks see every sampled document for that supplier. Only the text and document metadata go to `evaluate_all_checks`. Quote keys, labels and reviewer notes stay outside the grader.
- The [rubric](../rubric/rubric.json) supplies the grade definitions. Green requires the relevant combination of controls. Amber covers partial evidence. A specific missing certification alone does not establish the absence of all independent audits. There were no unambiguous Red examples, so Red performance is unknown.
- Ask Vendor means the selected evidence was insufficient. Its references identify reviewed context, never proof of absence. A disclosure contact alone does not demonstrate a clean incident history. No live CVE query forms part of this replay.
- AI use is in scope for Linear, Notion, Zapier and Atlassian. The other six use cases exclude AI. N/A reflects this choice. All 42 N/A decisions matched and are counted separately.
- Agreement is the number of exact grade matches divided by applicable vendor/check pairs. Evidence-only agreement also excludes expected Ask Vendor. A matching grade does not guarantee the best citation. Use `--json` to inspect the reviewed excerpts and actual source URLs together.

## Results

The three entries in each cell are baseline → first prototype → corrected prototype. Timings are median wall-clock milliseconds for seven complete offline passes on Python 3.13.5, excluding fixture loading and report formatting.

| Measure | Development | Validation |
| --- | --- | --- |
| Pages and quotes | 72 pages, 131 quotes | 20 pages, 32 quotes |
| Applicable matches | 75 → 106 → 106 of 109 | 20 → 21 → 22 of 29 |
| Agreement | 68.8% → 97.2% → 97.2% | 69.0% → 72.4% → 75.9% |
| Evidence-only matches | 60 → 89 → 89 of 92 | 14 → 15 → 16 of 23 |
| False Greens | 9 → 0 → 0 | 2 → 1 → 0 |
| Missed Greens | 12 → 1 → 1 | 3 → 3 → 3 |
| Replay time | 404 → 401 → 400 ms | 121 → 122 → 123 ms |

| Correct grades by check | Development | Validation |
| --- | --- | --- |
| C01 Attestations | 6 → 8 → 8 of 8 | 1 → 1 → 1 of 2 |
| C02 Residency and transfers | 4 → 8 → 8 of 8 | 1 → 1 → 1 of 2 |
| C03 DPA and GDPR | 7 → 8 → 8 of 8 | 2 → 2 → 2 of 2 |
| C04 Breach notice | 8 → 8 → 8 of 8 | 2 → 2 → 2 of 2 |
| C05 Identity controls | 7 → 8 → 8 of 8 | 1 → 2 → 2 of 2 |
| C06 Encryption | 4 → 8 → 8 of 8 | 1 → 2 → 2 of 2 |
| C07 Recovery and uptime | 5 → 8 → 8 of 8 | 1 → 1 → 1 of 2 |
| C08 Vulnerability disclosure | 8 → 8 → 8 of 8 | 2 → 2 → 2 of 2 |
| C09 Incident history | 8 → 8 → 8 of 8 | 2 → 2 → 2 of 2 |
| C10 Retention and deletion | 3 → 8 → 8 of 8 | 2 → 1 → 2 of 2 |
| C11 Subprocessors | 4 → 8 → 8 of 8 | 1 → 1 → 1 of 2 |
| C12 Model training | 2 → 3 → 3 of 3 | 0 → 0 → 0 of 1 |
| C13 Zero data retention | 1 → 3 → 3 of 3 | 0 → 0 → 0 of 1 |
| C14 Connector permissions | 1 → 1 → 1 of 3 | 0 → 0 → 0 of 1 |
| C15 Prompt injection | 2 → 3 → 3 of 3 | 1 → 1 → 1 of 1 |
| C16 Human approval | 2 → 2 → 2 of 3 | 1 → 1 → 1 of 1 |
| C17 Audit logs | 2 → 3 → 3 of 3 | 1 → 1 → 1 of 1 |
| C18 Model providers | 1 → 3 → 3 of 3 | 1 → 1 → 1 of 1 |

## What went wrong

[All 44 disagreements across the three runs](disagreements.csv) include the expected grade, all predictions, exact reviewed URLs and the union of URLs cited by the grader. A blank grader URL means it abstained on every run. The first eight suppliers had 34 baseline errors.

| Baseline error | Count | Example and adjustment |
| --- | ---: | --- |
| Evidence missed entirely | 15 | Four C10 misses included [Linear’s erasure request](https://linear.app/privacy) and [Notion’s bin deadline](https://www.notion.com/en-gb/help/duplicate-delete-and-restore-content). The grader now distinguishes rights, retention settings and timed deletion. |
| Amber graded Green | 9 | Three C06 errors included [Slack’s general encryption statement](https://slack.com/intl/en-gb/trust/security). Green now requires TLS 1.2 or 1.3 and evidence of AES-256 for stored data. [Linear’s conditional processor terms](https://linear.app/legal/ai-addendum) illustrate one of two C13 overstatements. |
| Green graded Amber | 8 | Three C02 misses included [Buttondown’s storage region](https://buttondown.com/legal/subprocessors) with [transfer terms](https://buttondown.com/legal/data-processing-agreement). Two C07 misses included [Plausible’s daily backups](https://plausible.io/security) with its [status page](https://status.plausible.io). The grader now recognises more storage and backup wording. |
| Ask Vendor graded Amber | 2 | The grader credited [a host’s attestation](https://buttondown.com/blog/security) and [an unfinished audit](https://plausible.io/compliance). Both now abstain. |

Treating Green as positive, development precision was 36/45 (80.0%) before and 47/47 after. Recall was 36/48 (75.0%) before and 47/48 (97.9%) after. These counts overlap the error categories above.

The largest check-level gaps were C10 (five), C02, C06 and C11 (four each), then C07 (three). C11 now recognises [register tables](https://trust.cal.com/subprocessors) alongside [separate notice terms](https://cal.com/dpa-scc). For checks with multiple required components, the grader selects an affirmative citation for each component so repeated references to one control cannot crowd out another.

## What still needs work

1. **Broaden independent validation.** Add a second reviewer, longer passages and real negative controls. The original validation run caught a regression on [Dropbox’s deletion policy](https://www.dropbox.com/privacy). Starting deletion after a period says nothing about when deletion finishes. The correction restored Amber. The latest run has no new errors on previously correct pairs.
2. **Distinguish permission inheritance from read/write separation.** The grader still misses partial controls in [Linear](https://linear.app/docs/agents-in-linear), [Notion](https://www.notion.com/help/notion-ai-connectors) and [Atlassian](https://support.atlassian.com/organization-administration/docs/ai-and-rovo-governance-guide/). It also misses [Notion’s confirmation setting](https://www.notion.com/help/choose-how-notion-agent-asks-for-your-approval).
3. **Separate supplier and processor commitments.** [Atlassian’s metadata settings](https://support.atlassian.com/rovo/kb/How-Rovo-customer-data-is-handled/) and [processor retention agreements](https://www.atlassian.com/trust/ai) warrant partial credit under the stated scope. Both currently return Ask Vendor.
4. **Check list and heading context.** Remaining core misses involve [grouped SOC reports](https://www.dropbox.com/business/trust/compliance), [storage geography](https://help.dropbox.com/security/physical-location-data-storage), [recovery tooling](https://www.atlassian.com/trust/data-protection) with [status](https://status.atlassian.com/), and [register subscriptions](https://www.atlassian.com/legal/sub-processors).

## Reproduce

From the repository root, run the following offline commands. The optional `--json` flag includes the full audit trail for each pair.

```sh
PYTHONPATH=src python3 benchmark/evaluate.py --repeat 7 --errors
PYTHONPATH=src python3 benchmark/evaluate.py --fixtures benchmark/validation --repeat 7 --errors
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

To compare earlier versions, export their Python sources and rubric into temporary directories and use the same fixtures and harness for every run. This leaves the checked-out branch untouched.

```sh
for rev in 30e1fce 49d2518 0287e01; do
  directory=$(mktemp -d)
  git archive "$rev" src/supplier_triage/*.py rubric/rubric.json | tar -x -C "$directory"
  for sample in ground_truth validation; do
    echo "$rev $sample"
    PYTHONPATH="$directory/src" python3 benchmark/evaluate.py --repeat 7 --fixtures "benchmark/$sample"
  done
done
```
