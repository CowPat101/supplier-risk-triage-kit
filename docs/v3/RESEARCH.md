# Supplier Risk Triage Kit v3 · competitive research

> Background research written before v3 was built. For current behaviour see [ASSURANCE.md](../ASSURANCE.md) and [RENDERING.md](../RENDERING.md).

**Build the evidence trail first.** Show which product a claim covers, who made it and what would settle the question. A hosted badge, a supplier statement and an independent register entry can describe the same thing with very different evidential weight.

28 December 2026 · Design only. Platform descriptions below are **Self-Claimed** in public documentation. No customer data, paid feeds or provider performance estimates. Some [NVD][nvd] and [registry][entry] details were visible in public search extracts only. Treat these as research pointers until checked directly. Links in the right column are public inputs or specifications for our proposed substitutes.

## What transfers to a public brief

| Platform | Documented method | Free substitute and limit |
|---|---|---|
| Dragos [WorldView][world] | Combines incident response, partner and open research for sector-specific OT intelligence. | Filter [CISA OT advisories][csaf] by documented product and role. No private incident visibility. |
| Dragos [Neighborhood Keeper][keeper] | Shares anonymised threat observations across participating organisations. | Group [ICSA][ics] references by product across public briefs. Count distinct advisories, never sites or observed attacks. |
| Dragos [OT advisories][ot] | Publishes vulnerabilities it discovers and discloses as a CVE numbering authority. | Cross-link published identifiers to [NVD][nvd] and [ICS revisions][csaf]. Preserve affected versions and source disagreements. |
| Recorded Future [Intelligence Graph][graph] | Links actors, infrastructure and targets across sources and layers on risk scores. | Link [supplier statements][hub] to [register records][entry] by offering. Explain each match. |
| Recorded Future [Third-Party Intelligence][rules] | Triggered risk rules contribute to company scores. Signals include leaked credentials on dark web and paste sites. | Extract incident type and response from [public disclosures][incident]. Show the rule and date. Never collect credentials, query dumps or infer current compromise. |
| Recorded Future [attack surface][surface] and [third-party monitoring][third] | Historical DNS and certificate data aid asset discovery. Monitors suppliers and fourth parties. | Use only supplier-linked hosts, existing [HSTS][hsts] observations and named [dependencies][list]. No scanning or inference of ownership from shared hosting. |
| [BitSight][bits] | Attributes daily observations to organisations and weights findings by vector with time decay where applicable. | Track first and last observation per exact URL and retire stale [security.txt][security] evidence. |
| [SecurityScorecard][ssc] | Groups issues into factors with severity-dependent penalties. | Group [transport observations][hsts] by rubric control. Collapse repeated headers on one host into one observation. |
| [UpGuard][up] | Aggregates domain and IP findings into asset scores and an organisation rating. | Keep [header evidence][hsts] per origin. Show coverage gaps separately so a portal cannot clear the product. |
| [Black Kite][bk] | Applies CWSS and CWRAF to controls and rolls grades into categories. | Map [NVD][nvd] weakness identifiers to review questions. Retain the triggering record without predicting loss. |
| [Panorays][pan] | Combines external tests with questionnaire results and business context. | Compare [privacy][policy] and [processing terms][dpa] against the selected use case. Turn gaps into questions. |
| [RiskRecon][rr] | Weighs issue severity against the value of the affected asset. | Prioritise [KEV][kev] matches on a documented in-scope service over incidental mentions. Unknown criticality stays unknown. |
| [SafeBase][safe] | Tracks access approvals, NDA acceptance and document changes. | Compare only [public catalogue][gate] labels between runs. Never infer approval or read event logs. |
| [Vanta][vanta] | Offers public and private centres with NDA controls for sensitive material. | Separate viewable items from [request-only titles][gate] individually. |
| [Drata][drata] | Organises a trust library and routes requests for sensitive documents. | Classify public [library entries][gate] by document type and queue gated titles for review. |
| [Whistic][whistic] | Profiles can separate products and include effective dates and external links. | Bind public artefacts to their named offering, as with [registry scope][entry]. Never merge sibling profiles by brand. |
| [Conveyor][conveyor] | Separates audience, NDA and download permissions. | Treat visible [index text][gate] as metadata. A view link alone gives no permission to download. |

## Ranked implementation plan

Rank reflects dependency order and expected reduction in misleading findings. Value is a design judgement from 1 (minor convenience) to 5 (can change a review decision), never a supplier score. S is a local rule, M spans documents, L requires entity or version matching. Phase 1 uses the current collection, 2 adds comparisons, 3 uses optional offline indexes. Times are proposed incremental ceilings.

| Technique | Inspired By | Free Public Source | Value (1–5) | Effort (S/M/L) | Legality/Licence | Latency Budget | Recommended Phase |
|---|---|---|---|---|---|---|---|
| 1 Evidence-provenance graph | Recorded Future | [Trust hub][hub] | 5 | M | Site terms | 60 ms | 1 |
| 2 Trust-centre platform detection and gated-document inventory | SafeBase, Vanta, Drata, Whistic, Conveyor | [Resources][gate] | 5 | S | Titles only at gates | 40 ms | 1 |
| 3 Per-finding confidence | SecurityScorecard | [Registry][fed] | 5 | S | Public fields | 20 ms | 1 |
| 4 Freshness and expiry | BitSight | [RFC 9116][security] | 4 | S | Date facts | 30 ms | 1 |
| 5 Cross-document control consistency | Panorays | [Policy][policy], [DPA][dpa], [hub][hub] | 5 | M | Minimal excerpts | 100 ms | 2 |
| 6 Certification scope exclusions | Whistic | [Marketplace][entry] | 5 | M | Export terms | 50 ms | 2 |
| 7 Fourth-party risk propagation | Recorded Future | [Subprocessors][list] | 5 | L | Named entities only | 100 ms | 2 |
| 8 Change notice windows | Drata | [DPA §4.4][dpa], [list][list] | 4 | M | Clause facts | 40 ms | 2 |
| 9 Withdrawn commitments | UpGuard | [Policy][policy] | 4 | M | Permitted local history | 60 ms | 2 |
| 10 Product → CVE → KEV | Black Kite, RiskRecon | [NVD][nvd], [KEV][kev] | 5 | L | [NIST notice][terms], [CC0][cc] | 200 ms | 3 |
| 11 OT/ICS relevance | Dragos | [CISA CSAF][csaf] | 5 | M | Check origin rights | 100 ms | 3 |

## Decision rules and failure cases

1. **Provenance.** Store subject, legal entity, offering, region, control, polarity and date alongside exact requested and final public URLs, retrieval time, section, permitted excerpt and content digest. Link claims to sources as supports, contradicts or supersedes. Collapse mirrored text by digest and publisher while preserving URLs. Require every link in a derived finding to be cited. Missing public evidence means **Ask Vendor**, with no guessed URL.
2. **Gates.** Extend the [existing fingerprints][code] with a link from the supplier to the portal, tenant name and visible branding. A script reference alone is ambiguous. In each public card pair its heading with its own access label. For example, [Vanta SOC 2 Type II Bridge Letter][gate] shows an access request. Record only that title and gate URL as **Ask Vendor**. A JavaScript shell proves nothing about available documents.
3. **Confidence.** Score evidence separately from risk. High requires a current independent authority matching entity, product, scope and fact, or a direct observation limited to that exact technical fact (**Verified**). Medium requires an explicit scoped first-party statement (**Self-Claimed**). Low covers stale, ambiguous or conflicting leads and forces **Ask Vendor**. No evidence gets no score. Repetition cannot promote a claim. Show the decisive reason and ask for the missing field.
4. **Freshness.** Parse effective date, audit period, explicit expiry and retrieval separately. Compare explicit deadlines with UTC now. [RFC 9116 §2.5.5][security] makes expired contact data stale. A copyright year or fetch date cannot renew it. Undated evidence leaves currency open. Ask for the successor without declaring a control failed.
5. **Consistency.** Compare privacy, security, DPA and trust-centre clauses only for matching products, roles, data classes, regions and overlapping periods. Preserve negation, exceptions and optional settings. Flag incompatible retention periods for the same records with both URLs and ask which governs. Silence or different backup and live-data periods are insufficient.
6. **Scope exclusions.** Compare the offered service with explicit inclusions and exclusions in a permitted [public export][fed]. The [Cloudflare for Government listing][entry] identifies a specific offering. Check the issuer's status field directly before marking it Verified. Vendor descriptions remain Self-Claimed. A different edition or unreadable register triggers a request for the exact scope annex.
7. **Fourth parties.** Join one disclosed service → processor edge to a dated public incident by legal entity, function and overlapping service period. Cite both URLs and ask about impact, never inherit a breach or grade. The [services list][list] separates support from Workers AI. Suppress unrelated roles, ambiguous names and circular links.
8. **Notice windows.** Detect newly listed processors between complete snapshots. [Cloudflare §4.4][dpa] specifies listing at least 30 days before processing and objections within ten days of notification. The [list][list] offers RSS. Keep first sighting, notification and processing start separate. Ask when notice was sent and by which channel. Never calculate a customer deadline from a crawl.
9. **Withdrawn commitments.** Diff matched clauses by subject, verb and qualifier across permitted snapshots. Flag a change from mandatory to optional only when both dated versions have public citations. Ignore moved text, translations and incomplete fetches. Ask whether the default changed. A missing page cannot establish withdrawal.
10. **Exposure.** Require a cited product and version, resolve vendor and component against [NVD applicability][nvd], honour exclusions and join exact CVE IDs to [KEV][kev]. For [CVE-2021-44228][cve], distinguish [Log4j Core from API alone][apache]. Report catalogue membership separately from deployment. Unknown version, backport or hosted build requires confirmation. No match gives no assurance.
11. **OT.** Require a documented industrial function and a model match in the latest CISA ICS-CERT advisory revision. [ICSA-26-022-02][ics] names CLICK controller models. Record advisory URL, revision and affected family. Ask for applicable firmware and mitigation status. Sector marketing alone cannot establish OT exposure. Deduplicate [republished advisories][csaf] by original ID.

## Collection and release limits

- Use public vendor data only. Check [robots rules][robots], terms and reuse rights per origin. Public visibility alone grants no licence. If uncertain, skip automation and request evidence. No sign-in, form submission, NDA, hidden endpoints or gated files. Retain only permitted facts and citations. Exclude personal data and secrets.
- Keep Python stdlib only. Use bounded HTML parsing, dictionaries, JSON and SQLite. Apply [ssrf_block_reason and the guarded opener][code] to every new request including robots, feeds and redirects. Recheck each destination, cap bytes and respect rate limits. A denied, unavailable or unparseable source yields Ask Vendor.
- Refresh optional indexes outside web requests. [NIST][terms] allows five anonymous calls per rolling 30 seconds and requests a prominent attribution disclaimer. Use the [CC0 KEV data][cc]. [CISA][csaf] also republishes vendor material, so review individual notices and link rather than redistribute. Load only permitted public registry exports. Record source, revision and refresh date. Skip missing or stale indexes.
- Target **25 s end to end** on Vercel. Share one monotonic deadline. Stop collection by 22 s, cap added analysis at 0.8 s (rows total 800 ms) and reserve 2.2 s for rendering and overhead. No new live requests by default. Drop optional work first and label incomplete coverage.
- Before enabling, replay the cited cases alongside duplicate pages, false brand matches, expired dates and denied redirects. Require zero unsupported Verified labels and zero gate crossings. Measure cold and warm end-to-end p95 separately from offline grading.

[world]: https://www.dragos.com/dragos-worldview
[keeper]: https://www.dragos.com/cybersecurity-platform/neighborhood-keeper/
[ot]: https://www.dragos.com/community/advisories
[graph]: https://www.recordedfuture.com/platform/intelligence-graph
[rules]: https://www.recordedfuture.com/legal/faq/third-party-risk
[surface]: https://www.recordedfuture.com/products/attack-surface-intelligence
[third]: https://www.recordedfuture.com/products/third-party-risk
[bits]: https://www.bitsight.com/guides/definitive-guide-bitsight-security-ratings
[ssc]: https://support.securityscorecard.com/hc/en-us/articles/8366223642651-How-SecurityScorecard-calculates-your-scores
[up]: https://help.upguard.com/en/articles/3765184-how-are-upguard-s-security-ratings-calculated
[bk]: https://blackkite.com/blog/cybersecurity-ratings
[pan]: https://panorays.com/cyber-posture-rating-explained/
[rr]: https://blog.riskrecon.com/hubfs/Scoring%20Model%20August%202020/RiskRecon-RatingMethodology.pdf#page=6
[safe]: https://docs.safebase.io/docs/audit-log-event-reference
[vanta]: https://help.vanta.com/en/articles/11346105-frequently-asked-questions-trust-centers
[drata]: https://drata.com/products/assurance/customer-trust-portal
[whistic]: https://www.whistic.com/resources/blog/whistic-profile-gets-a-new-look-and-feel
[conveyor]: https://docs.conveyor.com/docs/documents-sharing-access
[gate]: https://trust.vanta.com/tabs/vanta/resources
[hub]: https://www.cloudflare.com/trust-hub/
[policy]: https://www.cloudflare.com/privacypolicy/
[dpa]: https://www.cloudflare.com/cloudflare-customer-dpa/
[list]: https://www.cloudflare.com/gdpr/subprocessors/cloudflare-services/
[incident]: https://blog.cloudflare.com/thanksgiving-2023-security-incident/
[fed]: https://www.fedramp.gov/marketplace/guide/
[entry]: https://marketplace.fedramp.gov/products/FR2000863987A/
[security]: https://www.rfc-editor.org/rfc/rfc9116.html
[hsts]: https://www.rfc-editor.org/rfc/rfc6797.html
[robots]: https://www.rfc-editor.org/rfc/rfc9309.html
[nvd]: https://nvd.nist.gov/developers/vulnerabilities
[terms]: https://nvd.nist.gov/developers/start-here
[kev]: https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities.json
[cc]: https://github.com/cisagov/kev-data/blob/develop/LICENSE
[csaf]: https://github.com/cisagov/CSAF
[ics]: https://github.com/cisagov/CSAF/blob/develop/csaf_files/OT/white/2026/icsa-26-022-02.json
[cve]: https://nvd.nist.gov/vuln/detail/CVE-2021-44228
[apache]: https://logging.apache.org/security.html
[code]: https://github.com/CowPat101/supplier-risk-triage-kit/blob/3648444c8f61e9f029bd1e65a078b533f4940ae9/src/supplier_triage/collector.py
