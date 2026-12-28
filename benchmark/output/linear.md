# Supplier Risk Triage Brief — Linear

**Tier:** **Tier 2 (Targeted Review)** | **Primary URL:** [https://linear.app](https://linear.app) | **Assessed:** 2026-12-28 18:49 GMT

**Use case:** Internal software issue tracking and AI-assisted ticket triage  
**Context flags:** Sensitive data: `Yes` · Autonomous writes: `No` · AI/Agentic scope: `Applicable`

> **Tiering rationale:** Assigned Tier 2 (Targeted Review) because the supplier touches internal or sensitive data without autonomous write actions.  
> **Recommended action:** Conduct a focused targeted review and resolve the 3–5 prioritised gap questions with the vendor prior to onboarding.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **9** | **2** | **0** | **7** | **0** | **13 ok** / 0 blocked / 2 JS-shell (15 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages confirm SOC 2 Type II, ISO/IEC 27001. <br>*"`Linear undergoes regular Service Organization Controls audits (SOC 2 Type II).`"* | [linear.app/security](https://linear.app/security) · [linear.app/dpa](https://linear.app/dpa) |
| `C02` | **Data residency & cross-border transfers** | **AMBER** | Public pages confirm cross-border transfer mechanisms, but regional data residency options were not fully detailed. <br>*"`“EU SCCs” means the standard contractual clauses approved by the European Commission in Commission Decision 2021/914 dated 4 June 2021, for transfers of personal data to countries not otherwise recognized as offering an adequate…`"* | [linear.app/dpa](https://linear.app/dpa) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, UK GDPR, SCCs terms. <br>*"`You hereby consent to the transfer of your data to the U.S. pursuant to: (i) a data processing agreement incorporating standard data protection clauses promulgated by the European Commission, a copy of which can be obtained at…`"* | [linear.app/privacy](https://linear.app/privacy) · [linear.app/dpa](https://linear.app/dpa) · [linear.app/legal/google-data-usage](https://linear.app/legal/google-data-usage) |
| `C04` | **Incident / breach notification SLA** | **AMBER** | Public terms commit to breach notification 'without undue delay' / promptly, but no numeric hour SLA was specified. <br>*"`In the event of a Personal Data Breach, Linear shall, without undue delay, inform Customer of the Personal Data Breach and take such steps as Linear in its sole discretion deems necessary and reasonable to remediate such…`"* | [linear.app/dpa](https://linear.app/dpa) |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA. <br>*"`Single sign-on (SSO)`"* | [linear.app/security](https://linear.app/security) · [linear.app/dpa](https://linear.app/dpa) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages confirm encryption both in transit and at rest. <br>*"`OAuth tokens are encrypted at rest and in transit and are stored only as long as the connection remains active.`"* | [linear.app/legal/google-data-usage](https://linear.app/legal/google-data-usage) · [linear.app/security](https://linear.app/security) · [linear.app/dpa](https://linear.app/dpa) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Public Status Page. <br>*"`These include an Access Control Policy, Business Continuity and Disaster Recovery Policy, and a Secure Development Policy.`"* | [linear.app/dpa](https://linear.app/dpa) · [linearstatus.com](https://linearstatus.com/) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Public disclosure channel verified (RFC 9116 security.txt). <br>*"`Contact: mailto:security@linear.app \| Expires: 2027-12-31T23:59:00.000Z \| Policy: https://linear.app/security/vulnerability \| Encryption: https://linear.app/.well-known/pgp-key.txt`"* | [linear.app/.well-known/security.txt](https://linear.app/.well-known/security.txt) |
| `C09` | **Public breach / CVE track record** | **GREEN** | Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor). <br>*"`Live NVD CVE API v2.0 lookup for 'linear.app' (domain: linear.app): 0 raw keyword hits returned; 0 product-matched CVE(s) identified.`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=linear.app&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **Ask Vendor** | No concrete customer data retention schedule or deletion timeline was found in the fetched public pages. | — |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`Linear provides a mechanism to subscribe to notifications of new Authorized Sub-Processors at https://linear.app/settings/account/notifications.`"* | [linear.app/dpa](https://linear.app/dpa) · [linear.app/legal/aup](https://linear.app/legal/aup) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **Ask Vendor** | No explicit public statement on AI model-training defaults or opt-out was found in the fetched pages. | — |
| `C13` | **Zero-data-retention (ZDR) availability** | **Ask Vendor** | No public documentation confirming or ruling out zero-data-retention (ZDR) for AI inputs/outputs was found in the fetched pages. | — |
| `C14` | **Tool/connector read-vs-write permissions** | **Ask Vendor** | No public documentation detailing read-vs-write permission scoping for tools, connectors, or API tokens was found in the fetched pages. | — |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **Ask Vendor** | No public technical documentation on prompt-injection mitigations or untrusted-data isolation boundaries was found in the fetched pages. | — |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **GREEN** | Public security docs confirm exportable or SIEM-integrated audit logging for user/API actions. <br>*"`Audit logs automatically keep track of important workspace events over the last 3 months.`"* | [linear.app/security](https://linear.app/security) |
| `C18` | **Third-party LLM / subprocessor chaining** | **Ask Vendor** | No public disclosure clarifying third-party LLM providers or AI subprocessor chaining was found in the fetched pages. | — |

## Targeted Follow-Up Questions (Prioritised)

1. **[C12 — Model-training defaults / opt-out | Ask Vendor]** Does Linear exclude all organisation prompts, files, and outputs from AI model training by default on our intended plan for Internal software issue tracking and AI-assisted ticket triage, and is this commitment binding in contract?
2. **[C10 — Data retention & deletion | Ask Vendor]** What are Linear's exact retention periods and deletion SLAs for active customer data, logs, and backups upon user request or contract termination?
3. **[C13 — Zero-data-retention (ZDR) availability | Ask Vendor]** Is Zero-Data-Retention (ZDR) available for Linear on our target tier for Internal software issue tracking and AI-assisted ticket triage, which endpoints or features are excluded (e.g. abuse-monitoring logs), and what contractual addendum is required?
4. **[C18 — Third-party LLM / subprocessor chaining | Ask Vendor]** Which third-party LLM or AI model providers receive customer data when using Linear for Internal software issue tracking and AI-assisted ticket triage, can model routing be pinned, and do downstream providers enforce ZDR and non-training terms?
5. **[C15 — Untrusted-data & prompt-injection boundaries | Ask Vendor]** What architectural controls does Linear enforce to prevent indirect prompt injection and isolate untrusted external content from privileged actions in Internal software issue tracking and AI-assisted ticket triage?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 18:49 GMT** using polite public HTTP requests.

| Category | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Subprocessors | `js_shell` | 200 | 0 | [linear.app/subprocessors](https://linear.app/subprocessors) | JS-rendered SPA shell (8 extracted chars, 12 scripts); requires headless browser. |
| Trust & Security | `ok` | 200 | 2,622 | [linear.app/security](https://linear.app/security) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 23,706 | [linear.app/privacy](https://linear.app/privacy) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 4,873 | [linear.app](https://linear.app) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 40,127 | [linear.app/dpa](https://linear.app/dpa) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 450 | [trust.linear.app](https://trust.linear.app/) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 209 | [linear.app/.well-known/security.txt](https://linear.app/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Resilience & Status | `ok` | 200 | 770 | [linearstatus.com](https://linearstatus.com/) | Fetched cleanly. |
| AI Governance | `ok` | 200 | 6,422 | [linear.app/legal/google-data-usage](https://linear.app/legal/google-data-usage) | Fetched cleanly. |
| Trust & Security | `js_shell` | 200 | 0 | [linear.app/join-slack](https://linear.app/join-slack) | JS-rendered SPA shell (0 extracted chars, 14 scripts); requires headless browser. |
| Privacy & DPA | `ok` | 200 | 1,409 | [linear.app/legal](https://linear.app/legal) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 37,508 | [linear.app/terms](https://linear.app/terms) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 804 | [linear.app/contact/sales](https://linear.app/contact/sales?message=Our%20company%20is%20subject%20to%20HIPAA%20compliance%20and%20we%20are%20interested%20in%20entering%20into%20a%20Business%20Associate%20Agreement%20(BAA)%20with%20Linear.) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 9,316 | [linear.app/legal/aup](https://linear.app/legal/aup) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 133 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=linear.app&resultsPerPage=15) | Live NVD lookup complete: 0 product-matched CVE(s) out of 0 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 18:49 GMT · Public vendor evidence only.*
