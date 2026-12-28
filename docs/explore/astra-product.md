# From a single brief to a supplier review queue

**Build a portfolio queue first, then compare repeat runs and add a cited intelligence timeline.** The reviewer should be able to pick the next supplier, see what changed, open the public evidence and take away the questions still worth asking.

Design proposal for `srtk` at `30e1fce364342ca27ff7f59368d7bb5fe69acf1a`. All new commands, routes, storage and screens below are proposals. The measurements use saved public outputs. No live supplier reassessments or reviewer interviews were conducted.

## Why these three

The [UK NCSC guidance on prioritisation](https://www.ncsc.gov.uk/collection/assess-supply-chain-cyber-security/stage-4-integrate-the-approach-into-existing-supplier-contracts/step-2-risk-assess-and-prioritise-your-contracts) starts with a supplier register and focuses attention on critical work. Its [monitoring guidance](https://www.ncsc.gov.uk/collection/assess-supply-chain-cyber-security/stage-3-apply-the-approach-to-new-supplier-relationships/step-3-monitor-supplier-security-perfomance) treats changes in public signals as prompts for dialogue. [NIST CSF 2.0, GV.SC-04 and GV.SC-07](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf) likewise links prioritisation to ongoing risk review. Business criticality still needs human judgement. The kit can show review depth, evidence and uncertainty.

Imagine a reviewer reopening a supplier assessment before renewal. The queue shows a newly missing source for C11. The comparison shows the previous citation and the latest fetch failure. The reviewer retries collection or asks for the current public subprocessor register. The timeline keeps the previous observation dated. Nothing in that sequence establishes that a subprocessor was removed.

### What works today

| Starting point | Where the reviewer runs out of help |
| --- | --- |
| [CLI](../../src/supplier_triage/cli.py) writes JSON, Markdown, HTML and optional ZIP. `benchmark` runs suppliers sequentially and writes a summary. | Reusing a directory replaces files by display-name slug. The summary has counts and paths, without check history. A slug can collide. |
| [Web UI](../../src/supplier_triage/web/index.html) posts one domain and three flags, holds one result and offers filters, expandable sources, copyable questions and downloads. | [Benchmark routes](../../src/supplier_triage/server.py) can read packaged examples. They do not index new live runs. Opening a second result replaces the first on screen. |
| [Engine](../../src/supplier_triage/engine.py) evaluates 18 checks, can escalate a tier from privacy evidence and marks seven AI checks N/A when excluded. | [Question selection](../../src/supplier_triage/questions.py) limits follow-ups to five and can add Green confirmations to reach three. The question list cannot stand in for all gaps. |
| [Result JSON](../../src/supplier_triage/models.py) includes findings, documents, tier and enriched signals. [ZIP](../../src/supplier_triage/renderer.py) can carry more source material. | The JSON preview is clipped at 420 characters before an optional ellipsis. [Finding construction](../../src/supplier_triage/evaluator.py) selects one snippet and ranks URLs separately. The first link need not support that particular quote. |

### Decision order

Value reflects how often this helps a review and what mistake it prevents. Effort is relative to the existing stdlib application. Low means a projection of existing fields, medium adds a schema or comparison rules, high needs new operational or governance controls. Risk is the impact of a misleading result or unintended disclosure. These are product judgements.

| Rank and scope | Value / effort / risk | Reason for position |
| --- | --- | --- |
| 1. Portfolio and complete gap queue | High / Medium / Medium | Useful on the first import. Prevents unasked checks disappearing behind a shortlist. |
| 2. Re-triage comparison and due list | High / Medium / High | Reuses history. Must separate evidence loss, changed collection and credible changes before automating alerts. |
| 3. Open, cited intelligence timeline | High / Medium / High | Makes each alert inspectable. Start with sources already collected. Broad external feeds would increase effort and attribution risk. |
| 4. Slack and Jira handover files | Medium / Low / Low | Save manual formatting. Offer plain text and formula-safe CSV with check IDs, exact citations and unanswered questions. Preview locally, never send automatically. |
| 5. Versioned integration API and webhooks | Medium / High / High | Ship read contracts with the first three. Defer external delivery until authentication, approved destinations, retries and duplicate suppression exist. |
| 6. SIG Lite and CAIQ evidence mapping | Medium / High / High | A rubric match seldom answers every clause. Start with evidence suggestions for reviewer confirmation. |
| 7. Shareable brief links | Medium / High / High | Downloads already work. Hosted snapshots need redaction, access control, durable storage, expiry and revocation. |
| 8. Risk acceptance notes | Medium / High / High | Acceptance needs authority, private rationale and expiry. Keep that decision in the organisation’s existing process. |

For questionnaire mapping, accept a locally supplied, permitted crosswalk of framework version, question ID, required facets and check IDs. Return public evidence per facet or **Ask Vendor**. Never infer “No” from silence or “Yes” from Green. Leave attestation to the supplier. [Shared Assessments describes the SIG access terms](https://sharedassessments.org/about-sig/?sa_silent_sso_checked=1). [CSA publishes versioned CAIQ resources](https://cloudsecurityalliance.org/artifacts/cloud-controls-matrix-v4-1), including distinct reference and submission materials. Bundle no questionnaire text by default.

An acceptance handover can export the snapshot ID, check ID, gap and cited evidence. Keep the approver, rationale, scope, expiry and re-review trigger in the external decision record. Acceptance never changes a finding. A future shared link should point to a frozen, explicitly selected public extract with revocable access. Exclude use-case text, private notes and raw bundles. A cached run ID offers no such controls.

## What the saved runs show

Read-only Python 3.13.5 experiments at the baseline. Inputs were the ten [benchmark outputs](../../benchmark/output/) and three [small supplier outputs](../../benchmark/small-vendors/), excluding the summary. The files cover Anthropic, Cursor, Figma, Linear, Loom, Notion, OpenAI, Slack, Vercel, Zapier, Buttondown, Cal and Plausible. The 13 files totalled 436,775 bytes with 234 checks and 253 document records. These figures describe file contents and interface choices. They do not measure current supplier posture or time saved by a person.

| Offline comparison | Before | After |
| --- | --- | --- |
| Queue across 13 briefs | Following only shortlisted gap IDs finds 59 gaps in 3.300 ms | Indexing all findings finds 80 in 3.260 ms. Eight briefs contain additional gaps. |
| Compare 3 historical pairs | 4 status differences and 17 further source or snippet differences in 1.552 ms | 21 marked for method review, 0 attributed automatically to suppliers in 1.603 ms |
| Evidence index across 172 rated checks | Taking only the first URL gives 172 references in 3.707 ms | Keeping all gives 376 references in 3.733 ms. 118 checks have multiple URLs. |

- **Queue** — 61 shortlisted questions included two Green confirmations. The 21 extra gaps comprised four Ask Vendor and 17 Amber. The existing expanded brief still contains them.
- **History** — compare Buttondown, Cal and Plausible at `779a973` and `b323ac8`. Scope flags, use case, vendor URL and rubric version matched within each pair. Git shows changes in both collector and evaluator between these revisions. Of 54 checks, 33 had the same status, URL set and snippet. Method changes preclude attribution even when the rubric version matches.
- **Citations** — every rated row had a snippet and its URLs joined to successful HTTP 200 document records. Only 13 of 172 snippets occurred literally in any corresponding saved preview. This test cannot establish what the full page contained. Never reconstruct the missing quote-to-source mapping by position.

**Reproduction.** Ran `PYTHONPATH=src python3 -m supplier_triage --help` and inline `python3 -` stdlib analyses. The analyses used sorted `Path("benchmark").glob("*/*.json")` excluding `benchmark-summary.json`, `json.loads` and these rules.

1. Group by vendor URL, use case and the three flags. Count Red, Amber and Ask Vendor check IDs first intersected with question IDs, then unrestricted. Count each check once per group.
2. Read each historical file with `git show REV:benchmark/small-vendors/NAME.json` using the revisions above and `buttondown`, `cal`, `plausible`. Compare by check ID, status first, then exact URL sets and snippet strings. Compare source bytes for both Python modules across revisions before timing. Reclassify differences if either module differs.
3. Join each rated row to its run’s `outcome=ok`, HTTP 200 documents by exact `final_url`. Count check-to-URL references, then test case-sensitive snippet containment in the matching previews. The first-URL case represents the collapsed web row. Expanding it already exposes all links.

Timings are median milliseconds per complete pass from `timeit.repeat(number=100, repeat=7)`, including JSON decoding, with warm file reads for the queue and citation index and preloaded Git blobs for the comparison. The comparison used a single method-change flag for both revisions, computed before timing. Small timing differences have no practical significance. These are in-memory projections, without live collection, storage writes, network latency or UI rendering.

## Shared contract for the three features

**One snapshot per run.** Preserve existing exports. Add an opt-in, versioned JSON snapshot written before a slug can be reused. Keep the first implementation local and single-user. Each public hosted request handles one bounded collection. No additional Python packages are needed.

| Record and key | Minimum fields and rules |
| --- | --- |
| Scope, `scope_id` | Validated public origin and explicit product path, generic use-case label, sensitive data, autonomous writes and AI applicability. Use a stable digest of the scope tuple. Normalise host case and default ports only. Keep distinct subdomains and products separate. Require confirmation for guessed domains or aliases. |
| Snapshot, `snapshot_id` | UUID, scope ID, UTC capture time, original London display time, schema and rubric versions, rubric digest, collector/evaluator/extractor versions, collection options (seed set, page cap, timeouts, budget and enabled probes), completeness, tier with rationale and escalation citations, questions and findings. |
| Document, `(snapshot_id, doc_id)` | Requested URL, exact public final URL, fetch time, outcome, HTTP status, discovery source, category and optional extracted-text digest. Record failed attempts separately from evidence. |
| Finding, `(snapshot_id, check_id)` | Existing status, summary, provenance, freshness, detected items and ranked question if present. Keep all source URLs. Store each supporting passage with its own document ID, exact excerpt or JSON field path, value and match reason. |

**Capture citations before ranking loses the association.** Retain the relevant [evaluator hits](../../src/supplier_triage/evaluator.py) at evaluation time. For each assertion require a public HTTP(S) final URL from that run, a successful HTTP 200 fetch, and supporting source text or a specific field in the original public response. Keep the exact URL including necessary public query parameters. Exclude credentials and access tokens. A shortened label, generated summary, document title or nearby link cannot substitute for the source. Show **Ask Vendor** if absent, ambiguous, blocked or unsupported. Reserve **N/A** for explicitly excluded checks. Carry those rules through every view and export.

**Legacy import.** Read standalone result JSON or the `result` member of a response. Ignore aggregate summaries. Use a digest of canonical JSON for repeatable legacy IDs. Omit raw use-case prose from new snapshots, including any interpolated in questions. Use generic scope labels and regenerate the question text from those labels. Accept only public, generic imports. Preserve original times and flag unknown precision, method or coverage. Group only after validating the public scope fields. Never infer missing provenance or current intelligence fields. Display the dated original rating, snippet and complete source list together as historical material when the structural join succeeds. Never present imported data as freshly verified. Mark unpaired quotes explicitly. Require a fresh supported run before promoting them to current intelligence. Failed joins yield Ask Vendor in the review view. Recompute counts from findings and reject duplicate check IDs, unknown statuses and incompatible schemas with a file-specific error.

**Separate workflow state.** Keep a local `ReviewState(scope_id, baseline_id?, reviewed_at?, cadence_days?, last_attempt_at?, next_fetch_at?, pending_snapshot_id?)` alongside the snapshots. Never include this file in exports or use it as supplier evidence. An assessment can be reviewed with gaps outstanding. No private notes, supplier replies or acceptance decisions enter the dataset.

**Storage and API boundary.** Store immutable JSON files under `<history>/<scope_id>/<snapshot_id>.json` using validated opaque IDs, temporary writes and atomic rename. Importing identical data is a no-op. Reject conflicting content under the same ID. A disposable local `sqlite3` index on scope, time and check ID can accelerate larger collections. Keep raw evidence packs separate and optional. Retain local history until explicit deletion. Cap each import at 4,200,000 bytes, process one file at a time and report rejections. Deletion removes selected files and reindexes dependent rows. Report missing baselines. Never import pickle, execute HTML, follow imported URLs or expose arbitrary paths.

- Add `--history DIR` to `triage` and `benchmark`. Save each successful run independently. Add new verbs to both the parser and the [CLI shorthand dispatch](../../src/supplier_triage/cli.py). Existing commands keep their defaults.
- Only explicit loopback `srtk serve --history DIR` exposes the read-only history routes below. Require a recognised Host, same-origin access, no cross-origin reads and `Cache-Control: no-store`. Escape untrusted text. Paginate at 50 rows with an opaque cursor tied to the index revision. Return 400 for invalid filters, 404 for unknown IDs and 409 for stale cursors. Never accept a file path over HTTP.
- On Vercel, propose `POST /api/v1/triage` with the current single-supplier input, returning one downloadable snapshot without ZIP, cache dependence or history writes. Keep the existing endpoint compatible. Import and compare files in the browser session or via local CLI. Use shared test fixtures to check that browser and Python comparisons agree. No hosted history routes, automatic uploads or background polling. Longer retention is an explicit local save.

### Deployment budget

The [current configuration](../../vercel.json) sets **60 seconds**. The [Hobby maximum with Fluid compute](https://vercel.com/docs/functions/configuring-functions/duration) is **300 seconds**. Keep the 20-second default collection budget, current 45-second web maximum and at least 15 seconds of planned headroom at the configured cap. Bound in-flight work against a monotonic deadline. If time runs short, mark incomplete coverage. A failed invocation leaves the previous snapshot untouched. Never batch a portfolio inside one invocation.

The [adapter](../../api/index.py) reads up to 65,536 bytes and the [router](../../src/supplier_triage/server.py) rejects bodies over 64,000. Each historical pair exceeded 64,000 bytes even before wrapping. Keep comparisons local. Enforce the existing 4,200,000-byte response target on the final encoded projection under [Vercel’s 4.5 MB buffered response limit](https://vercel.com/docs/functions/limitations). Omit previews first, then return 413 with a CLI recovery instruction if still too large. Never truncate citations.

`RunStore` keeps 24 recent entries with a best-effort temporary disk cache. [Instance-local scratch files](https://vercel.com/docs/functions/runtimes) cannot provide cross-instance history. Durable hosted storage, authentication and a scheduler would be optional future infrastructure. Reuse existing [SSRF checks](../../src/supplier_triage/collector.py) for supplier inputs, extra URLs, redirects and every new live fetch. No direct fetch from imported data.

## 1. Portfolio and complete gap queue

**Reviewer question — Which assessment needs attention next, and what should I ask?**

- **Model.** Derive one `ReviewRow` per scope with latest attempt, latest usable snapshot, tier, age, next review date, coverage warning, counts by status, shortlisted gap count and total gap count. Set optional `cadence_days` per scope with `srtk portfolio cadence --history DIR --scope ID --days N`. A new schedule is due immediately if the scope has never been reviewed. With no cadence show “Unscheduled”. When legacy timestamps tie, ask the reviewer to choose the latest run.
- **Surface.** `srtk portfolio import DIR --history DIR` validates files offline and reports added, duplicate and rejected counts. `srtk portfolio list --history DIR --due --format json` returns due rows. Omit `--due` for all. Local `GET /api/v1/portfolio?tier=1&due=true` returns `{rows,next_cursor}`. `GET /api/v1/snapshots/{id}` opens the complete dated brief.
- **Ordering.** Put evidenced Red checks first, then overdue reviews, then the rest. Within each group order by tier 1 to 3, oldest review first, then scope ID. Display the reason for each position. Keep collection errors in a visible retry list even when a previous complete brief exists. Never sort suppliers by percentage Green. Coverage, review depth and evidence outcomes mean different things.
- **Action.** Open the top questions in their existing priority order and show how many other gaps remain. Expand to all applicable Red, Ask Vendor and Amber checks with citations or a plain gap reason. For omitted questions use the matching rubric template when available. Otherwise request clarification by check name, preserving its original status. Keep Green confirmations separate. Use check IDs for handover.

**Release check.** Import the 13 files twice and get 13 scopes and the same 80 historical gap rows. A changed AI flag starts another scope. Identical display names cannot merge suppliers. A failed refresh keeps the last usable brief dated and visible.

## 2. Re-triage comparison and monitoring

**Reviewer question — Has the evidence changed enough to reopen a review?**

- **Model.** `Comparison(base_id, current_id, compatibility, coverage, changes[])` with one change per check ID, old and new status, both sets of evidence references, reason and next action. Track tier changes and their escalation sources separately. Store a local baseline pointer per scope. Only explicit reviewer selection advances it.
- **Surface.** `srtk diff BASE.json CURRENT.json --format md` runs offline. `GET /api/v1/diff?base=ID&current=ID` returns the same comparison as JSON. `srtk portfolio baseline --history DIR --snapshot ID` pins a baseline. Without one, offer the previous compatible complete snapshot and label it provisional.
- **Refresh.** `srtk monitor --history DIR --due --dry-run` lists due scopes. Replace `--dry-run` with `--run --targets FILE` for collection. The local allowlist maps scope IDs to validated public target URLs and flags. Reject mismatches. An optional local scheduler can invoke it. Process one supplier at a time, lock by scope, retry transient failures at most once with backoff and checkpoint after each run. Record failures without changing the baseline or moving the due date. After a failed retry defer the next fetch until the next day. A successful refresh remains pending review and suppresses further scheduled fetches until reviewed. Selecting a baseline records the review date and sets the next due date from the local cadence. Deduplicate repeat notices by scope, baseline and changed evidence.

Apply the first relevant rule per check. When independent evidence still supports a rating, flag any missing sources separately and continue comparing the supported evidence. Always keep the underlying observations accessible.

| Condition | Reviewer sees | Action |
| --- | --- | --- |
| Different target, use case or flags | Different scope | Refuse automated comparison. N/A transitions are applicability changes. |
| Unknown or changed rubric, engine, extraction or collection settings | Method review | Show differences side by side. Establish a comparable baseline before attributing changes. |
| Earlier source now blocked, missed, timed out or unreadable | Coverage lost | Mark unsupported checks Ask Vendor. Link the old citation only on the historical side. Retry without asserting a control was withdrawn. |
| Earlier passage missing from a readable page with no replacement evidence | Passage no longer found | Show the previous passage and the latest fetch outcome. Ask Vendor. A text edit alone cannot prove withdrawal. |
| Previously unsupported, now cited | Evidence available | Inspect the new passage. Publication may predate discovery. |
| Comparable evidence supports a different rating | Rating changed | Show exact sources and excerpts for each supported side. Review before taking action. |
| Same rating, different supporting passage or URL set | Evidence changed | Distinguish moved sources from changed wording. Ignore display order, whitespace, elapsed time and rolling age labels. |
| Same supporting content and rating | No observed change | Suppress repeat alerts. Report gaps and incomplete coverage separately. |

**Release check.** Reversing source order creates no alert. A missing source cannot turn into Red or silent approval. A new usable source can support a finding independently. The three historical pairs must expose all 21 differences for method review. A stopped refresh resumes without duplicating earlier work.

## 3. Open intelligence timeline

**Reviewer question — What happened, when did we learn it, and what public source can I inspect?**

For the open, fully cited Recorded Future-style view, start with a chronological record of policy changes and subprocessor mentions. Add published service incidents only once their precise sources are captured. Reuse the portfolio filters and link each observation back to its check. Keep unsupported leads out of the evidence feed.

- **Model.** `Observation(id, scope_id, kind, subject, observed_at, event_at?, source_refs[], check_ids[], match_basis, supersedes?)`. References point to snapshot, document and supporting passage or JSON field. Preserve the publisher’s date separately from the first fetch. Missing event dates stay unknown. Group repeats by scope, kind, exact source, subject and supporting value. Keep first and last observation times and retain superseded versions.
- **Surface.** `srtk intel --history DIR --scope ID --kind policy --format json` and local `GET /api/v1/intel?scope=ID&kind=policy` return dated observations with source references, a cursor and separate coverage gaps. Each card shows what was observed, why it matched, the excerpt, full source link and related question. A filter can show the same named provider across scopes with an independent citation for every association.
- **Boundaries.** Materialise from snapshots without new network calls. The hosted single-run response may include its own observations. History and cross-supplier grouping remain local. A new observation never rewrites a rubric finding or closes an Ask Vendor question by itself.

| Existing signal | Evidence required before display |
| --- | --- |
| [Policy dates and named subprocessors](../../src/supplier_triage/discovery.py) | Capture the exact dated clause or matching register entry at extraction. A name match is a mention. Show a new relationship only when the text states it. Absence from a later partial crawl proves nothing. |
| [Statuspage](../../src/supplier_triage/discovery.py) | The parser can combine two responses while retaining the summary URL. Capture the actual final incidents response URL and source field when using incident data. A service interruption alone cannot establish a breach. |
| [NVD](../../src/supplier_triage/collector.py) and advisory records | Preserve the exact fetched response URL, record identifier, field and product match basis. Require specific product evidence before association. A keyword hit or empty result cannot establish exposure or safety. |

**Release check.** An unsupported lead produces no asserted event. Without other supporting evidence the applicable check stays Ask Vendor. Inspecting any event reaches its exact source. A duplicate fetch preserves first-seen time. A summary link cannot stand in for an incident fetched elsewhere. Older files without these enriched fields produce “No supported observations available”.

## Delivery and validation

Start with the versioned capture and local portfolio import. Make comparison available on demand before enabling scheduled refresh. Add the timeline one source type at a time. Preserve the existing CLI, web response and ZIP contracts, and run `PYTHONPATH=src python3 -m unittest discover -s tests -v` including the redirect guards at every step.

In a first usability test, ask reviewers to choose the next case, identify a collection failure and trace one statement back to its public source. Measure time to select a case, gaps omitted from handover, incorrect supplier-change attributions and citations that cannot be traced. If reviewers miss gaps, surface the full count earlier. If they mistake missing evidence for deterioration, keep automatic alerts off until the distinction is clear.
