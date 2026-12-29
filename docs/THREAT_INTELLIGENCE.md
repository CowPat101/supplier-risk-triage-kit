# Public threat intelligence for supplier triage

The two signals below (the breach lookup is on by default; `--no-hibp` turns it off) answer different questions. Has a verified public breach record been associated with the supplied domain? Which previously observed values have changed at the same public URLs?

Both appear in the supplier JSON and Markdown, and breach history also appears in the Web UI. They leave the checks, scoring and follow-up ranking unchanged, and require no key, account or persistent service.

> The measurements and notes below were recorded on an earlier 18-check build. The current build runs 22 checks and shows further unscored signals from `src/supplier_triage/intelligence.py`.

## Use

```sh
PYTHONPATH=src python -m supplier_triage triage plausible.io --hibp --output-dir snapshots/first
PYTHONPATH=src python -m supplier_triage triage plausible.io --hibp --previous-dir snapshots/first --output-dir snapshots/second
```

- The breach lookup downloads the public [Have I Been Pwned](https://haveibeenpwned.com/) [catalogue](https://haveibeenpwned.com/api/v3/breaches) once per command, including a multi-supplier benchmark. Only the fixed catalogue URL goes to HIBP. The existing guarded HTTP helper checks redirects. The request has a four-second timeout cap and a 4 MiB body limit. A failure applies to the whole batch without immediate retries. The timestamp is in `breach_history.checked_at`.
- `breach_history` compares the supplied hostname locally, ignoring case, a trailing dot and leading `www.`. It keeps tenants separate and skips bare names. It accepts only verified records and excludes fabricated, retired, sensitive, spam, malware and stealer-log records. A match gives **Review** with the catalogue key, date and exact source URL in JSON. Confirm historical ownership, impact and remediation. Public coverage is incomplete. An absent match or an unavailable feed gives **Ask Vendor**, with separate reason codes.
- HIBP catalogue data is filtered and reduced under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Retain the visible link to [Have I Been Pwned](https://haveibeenpwned.com/) when displaying the results. See the [API documentation](https://haveibeenpwned.com/API/v3) and [terms](https://haveibeenpwned.com/TermsOfUse).
- `--previous-dir` reads a previous `<vendor_slug>.json` of up to 4 MiB from a separate directory. Use a trusted local export with the same supplier URL and display name. The comparison makes no requests. Keep the original report because live URLs can change. Missing, malformed, future or mismatched snapshots give **Ask Vendor** with a null change count.
- `snapshot_diff` compares explicit SPF endings, DMARC policies, Statuspage indicators and extracted document dates at identical URLs. It distinguishes missing coverage from changes, ignores moving age counters and preserves month-only dates. Equal dates do not establish equal text. An indicator is a point-in-time observation. A change needs review before drawing conclusions about risk.
- Run again with a new output directory to monitor over time. There is no scheduler, notification service or automatic storage beyond normal CLI outputs.

## Field test · 28 December 2026

Baseline HEAD and origin/main both resolved to `30e1fce364342ca27ff7f59368d7bb5fe69acf1a` with clean status `## main...origin/main`. The baseline ran before any source edits. The final run used the same four entries and order as [the saved configuration](../benchmark/threat-intel.json). Both excluded NVD to isolate the prototype from the existing keyword lookup. TLS and deep discovery remained enabled.

```sh
PYTHONPATH=src python -m supplier_triage benchmark --config .trial/vendors.json --output-dir .trial/before --max-pages 12 --timeout 4 --time-budget 15 --format md --skip-nvd
PYTHONPATH=src python -m supplier_triage benchmark --config benchmark/threat-intel.json --output-dir .trial/final --max-pages 12 --timeout 4 --time-budget 15 --format md --skip-nvd --hibp --previous-dir .trial/before
PYTHONPATH=src python -m unittest discover -s tests -q
```

For reproduction use the saved configuration for both runs. The temporary baseline config had identical JSON values. Times are the CLI's per-supplier `elapsed_seconds` including first-supplier catalogue loading, excluding process startup and file rendering. The collector budget is approximate. The Cal run exceeded it in both measurements.

| Supplier | Before → final · pages OK/total in both | Verified matches · changes/comparable |
| --- | --- | --- |
| [plausible.io](https://plausible.io) | 5.85 → 6.87 s · 11/12 | 0 · 0/6 |
| [cal.com](https://cal.com) | 16.18 → 15.51 s · 16/16 | 0 · 0/3 |
| [linear.app](https://linear.app) | 6.11 → 5.67 s · 16/16 | 0 · 0/3 |
| [buttondown.com](https://buttondown.com) | 6.50 → 5.79 s · 13/13 | 0 · 0/5 |
| **Sum** | **34.64 → 33.84 s · 56/57** | **0 · 0/17** |

The [Have I Been Pwned](https://haveibeenpwned.com/) [catalogue](https://haveibeenpwned.com/api/v3/breaches) returned HTTP 200 with 1,067 records at 22:17:25 UTC. All four results were **Ask Vendor**. No positive supplier claim follows from these measurements. Synthetic offline tests exercise matches and changed values.

The snapshots were minutes apart. The timings are single live observations, so the 0.80 s difference cannot establish a speed improvement. Median local comparison times over 100 in-process replays per supplier, including reading the prior JSON, were 0.408, 0.387, 0.366 and 0.419 ms respectively in the order above.

### Observed values in both snapshots

| Supplier | Email policy sources | Other comparable sources and gaps |
| --- | --- | --- |
| Plausible | [DMARC quarantine](https://cloudflare-dns.com/dns-query?name=_dmarc.plausible.io&type=TXT) · [SPF softfail](https://cloudflare-dns.com/dns-query?name=plausible.io&type=TXT) | December 2026 on [data policy](https://plausible.io/data-policy), [DPA](https://plausible.io/dpa) and [security](https://plausible.io/security), 10 December 2026 on [docs](https://plausible.io/docs). Ask Vendor for service status. |
| Cal | [DMARC quarantine](https://cloudflare-dns.com/dns-query?name=_dmarc.cal.com&type=TXT) · [SPF hardfail](https://cloudflare-dns.com/dns-query?name=cal.com&type=TXT) | [Status indicator `none`](https://status.cal.com/api/v2/summary.json). Ask Vendor for dated documents. |
| Linear | [DMARC reject](https://cloudflare-dns.com/dns-query?name=_dmarc.linear.app&type=TXT) · [SPF softfail](https://cloudflare-dns.com/dns-query?name=linear.app&type=TXT) | [Status indicator `none`](https://linearstatus.com/api/v2/summary.json). Ask Vendor for dated documents. |
| Buttondown | [DMARC quarantine](https://cloudflare-dns.com/dns-query?name=_dmarc.buttondown.com&type=TXT) · [SPF softfail](https://cloudflare-dns.com/dns-query?name=buttondown.com&type=TXT) | [Status indicator `none`](https://status.buttondown.com/api/v2/summary.json), [privacy 1 April 2026](https://buttondown.com/legal/privacy), [subprocessors 28 October 2026](https://buttondown.com/legal/subprocessors). |

## Source checks and selection

Single unauthenticated GETs from the worktree environment, including response body transfer unless specified. Timings measure endpoint access. They cannot establish a service level or the time between an event and publication. No load tests were performed. “Unspecified” means no numerical quota was found in the response or cited guidance. Cache lifetimes alone do not set quotas.

| Public source and probe | Access, reuse and rate evidence | Reliability and decision |
| --- | --- | --- |
| [HIBP catalogue](https://haveibeenpwned.com/api/v3/breaches) · 200 · 1.711 s · 1.15 MB | [Unauthenticated catalogue permitted for commercial use](https://haveibeenpwned.com/TermsOfUse) with [visible attribution](https://haveibeenpwned.com/API/v3). Numerical quota unspecified. Cache 300 s. Respect 429 and Retry-After. | **Implemented.** Strong domain key. Delayed disclosure, transfers and aliases require review. |
| Local snapshot comparison · under 0.5 ms median per vendor | Existing user-held reports. No extra API, quota or new redistribution rights. Preserve original citations. | **Implemented.** Same-source comparisons suppress crawl churn. Coverage gaps and date precision still matter. |
| [CISA KEV JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) · 200 · 0.460 s · 1,870 records | [CISA CC0 and typical weekday updates](https://github.com/cisagov/kev-data). Quota unspecified. Cache 1,759 s observed. | High-quality context for explicitly documented product CVEs. A name match cannot prove a supplier runs an affected version. Defer until product evidence is available. |
| [GDELT DOC query](https://api.gdeltproject.org/api/v2/doc/doc?query=%22data%20breach%22&mode=artlist&maxrecords=5&timespan=24h&format=json) · 429 · 12.747 s | Response requested one call per five seconds. [GDELT Project](https://www.gdeltproject.org/) [dataset terms](https://gdeltproject.org/about.html) require credit and a link. Publisher rights are separate. | First query throttled. Common names, duplicate stories and reports about customers make automatic attribution unreliable. |
| [BleepingComputer RSS](https://www.bleepingcomputer.com/feed/) · 200 · 0.162 s | Cache 600 s. Quota unspecified. [Terms](https://www.bleepingcomputer.com/terms-of-use/) restrict storage to personal non-commercial use and require written permission for redistribution. | Short editorial window and ambiguous mentions. Exclude from a general-purpose evidence archive. |
| [Ransomware.live v2](https://api.ransomware.live/v2/recentvictims) · 200 · 0.281 s · 100 entries | [Deprecated, one request/minute per endpoint](https://www.ransomware.live/api). [Terms](https://www.ransomware.live/t&c) describe a 30-minute cache, attribution, prior written commercial approval and restrictions on re-serving data. | Claims can be disputed, duplicated or misattributed. Exclude uncorroborated allegations. No leaked material accessed. |
| Google DoH [example](https://dns.google/resolve?name=example.com&type=A) · 200 · 0.126 s and [reserved typo](https://dns.google/resolve?name=exampel.invalid&type=A) · 200 · 0.129 s · DNS NXDOMAIN | [Google API terms](https://developers.google.com/speed/public-dns/terms). [1,500 QPS/IP planning threshold](https://developers.google.com/speed/public-dns/docs/isp), [429 possible](https://developers.google.com/speed/public-dns/docs/doh). | Multiplies calls per candidate. Defensive registrations, wildcard DNS and unrelated domains resemble impersonation. No supplier variants tested. |
| Shodan InternetDB [schema](https://internetdb.shodan.io/openapi.json) · 200 · 0.137 s and [documentation IP](https://internetdb.shodan.io/192.0.2.1) · 404 · 0.156 s | [Free for non-commercial use, enterprise licence for commercial use, weekly refresh](https://internetdb.shodan.io/). Quota unspecified. | Shared hosting and stale inferred metadata prevent supplier attribution. No vendor IP lookups. |
| [Old OFSI CSV](https://ofsistorage.blob.core.windows.net/publishlive/ConList.csv) · 409 · 0.458 s. [UK Sanctions List CSV](https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv) · 200 · 1.829 s · 50.67 MB | [OFSI closed on 28 January 2026](https://www.gov.uk/government/publications/the-uk-sanctions-list). GOV.UK states [OGL v3](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/) by default with exceptions. Quota unspecified. File dated 23 December. | Require legal entity identifiers, jurisdiction and human review. Name collisions, aliases and missing ownership context make domain-only results unsafe. |
| [OFAC SDN CSV](https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV) · 200 after redirect · 3.578 s · 5.87 MB | [Public download](https://ofac.treasury.gov/sanctions-list-service) with [User-Agent required](https://ofac.treasury.gov/sdn-list-data-formats-data-schemas/ofac-technical-actions-in-reverse-chronological-order/20240516_44/). Quota unspecified. [US federal works rule](https://www.copyright.gov/title17/92chap1.html#105) applies to qualifying works. No feed-specific reuse grant identified. | As above. Verify freshness and include aliases separately. A name-only miss cannot clear a supplier. |

## Ranked follow-ups

| Priority | Value | Effort / false-positive risk |
| --- | --- | --- |
| 1. Retain dated snapshots and highlight newly added verified HIBP catalogue keys | High. Distinguish new disclosures from historic incidents. | Low / low with complete feeds and the same domain |
| 2. Link CISA KEV to CVE IDs explicitly cited in supplier advisories | High. Prioritise remediation questions. | Medium / medium without deployment context |
| 3. Check UK and US lists only after resolving legal entity and jurisdiction | High where screening is required | High / high, analyst review essential |
| 4. Evaluate permitted incident-news metadata with primary-source confirmation | Moderate. Earlier leads for manual review. | Medium / high until corroborated |
