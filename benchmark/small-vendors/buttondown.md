# Supplier Risk Triage Brief — Buttondown

**Tier:** **Tier 2 (Targeted Review)** | **Primary URL:** [https://buttondown.com](https://buttondown.com) | **Assessed:** 2026-12-28 19:01 GMT (2.0s)

**Use case:** Customer newsletter and product release announcements  
**Context flags:** Sensitive data: `Yes` · Autonomous writes: `No` · AI/Agentic scope: `N/A (--no-ai)`  
**Live TLS/HTTPS posture:** TLSv1.3 · Issuer: Google Trust Services / WE1 · Expires: Feb 15 13:37:34 2027 GMT (48d) · HSTS: Yes · HTTP→HTTPS: Yes

> **Tiering rationale:** Assigned Tier 2 (Targeted Review) because the supplier touches internal or sensitive data without autonomous write actions.  
> **Recommended action:** Conduct a focused targeted review and resolve the 3–5 prioritised gap questions with the vendor prior to onboarding.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **6** | **5** | **0** | **0** | **7** | **22 ok** / 0 blocked / 0 JS-shell / 0 PDF (22 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **AMBER** | Partial assurance evidenced (Penetration Testing); SOC 2 Type II or ISO 27001 not explicitly confirmed. <br>*"`Regular security assessments and penetration testing`"* | [buttondown.com/legal/data-processing-agreement](https://buttondown.com/legal/data-processing-agreement) |
| `C02` | **Data residency & cross-border transfers** | **AMBER** | Public pages confirm cross-border transfer mechanisms, but regional data residency options were not fully detailed. <br>*"`8.2 To the extent that the Processing of Personal Data involves a transfer of Personal Data from the European Economic Area, the United Kingdom, or Switzerland to a country that has not been deemed to provide an adequate level…`"* | [buttondown.com/legal/data-processing-agreement](https://buttondown.com/legal/data-processing-agreement) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, UK GDPR, SCCs terms. <br>*"`Information about how your data is processed is outlined in our Data Processing Agreement ("DPA").`"* | [buttondown.com/legal/privacy](https://buttondown.com/legal/privacy) · [buttondown.com/legal/gdpr-eu-compliance](https://buttondown.com/legal/gdpr-eu-compliance) · [buttondown.com/legal/data-processing-agreement](https://buttondown.com/legal/data-processing-agreement) |
| `C04` | **Incident / breach notification SLA** | **GREEN** | Public terms specify a security/breach notification SLA of 72 hours (within 72h threshold). <br>*"`In the event that Buttondown, LLC becomes aware of a security breach which has resulted or may result in unauthorized access, use or disclosure of personal information Buttondown, LLC will promptly investigate the matter and…`"* | [buttondown.com/legal/privacy](https://buttondown.com/legal/privacy) · [buttondown.com/legal/data-processing-agreement](https://buttondown.com/legal/data-processing-agreement) |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **AMBER** | Public pages confirm MFA/2FA, RBAC/SCIM, but full SSO + MFA + RBAC coverage was not confirmed. <br>*"`Administrative access requires multi-factor authentication.`"* | [buttondown.com/legal/data-processing-agreement](https://buttondown.com/legal/data-processing-agreement) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages (and live TLS check where run) confirm encryption both in transit and at rest. <br>*"`HSTS (HTTP Strict Transport Security) tells web browsers to always connect to your domain over HTTPS instead of falling back to unencrypted HTTP.`"* | [docs.buttondown.com/hosting-domain](https://docs.buttondown.com/hosting-domain) · [buttondown.com/legal/data-processing-agreement](https://buttondown.com/legal/data-processing-agreement) · [buttondown.com](https://buttondown.com) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Public Status Page. <br>*"`Regular backups and disaster recovery procedures`"* | [buttondown.com/legal/data-processing-agreement](https://buttondown.com/legal/data-processing-agreement) · [status.buttondown.com](https://status.buttondown.com) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Public disclosure channel verified (RFC 9116 security.txt). <br>*"`Contact: mailto:support@buttondown.com \| Expires: 2027-12-23T00:44:55Z \| Preferred-Languages: en \| Canonical: https://buttondown.com/.well-known/security.txt`"* | [buttondown.com/.well-known/security.txt](https://buttondown.com/.well-known/security.txt) |
| `C09` | **Public breach / CVE track record** | **GREEN** | Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor). <br>*"`Live NVD CVE API v2.0 lookup for 'Buttondown' (domain: buttondown.com): 0 raw keyword hits returned; 0 product-matched CVE(s) identified.`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Buttondown&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **AMBER** | Customer deletion rights are stated, but concrete retention schedules and backup purge timelines were not confirmed. <br>*"`Upon your request to terminate your account, we will deactivate or delete your account and information from our active databases.`"* | [buttondown.com/legal/privacy](https://buttondown.com/legal/privacy) · [buttondown.com/legal/gdpr-eu-compliance](https://buttondown.com/legal/gdpr-eu-compliance) |
| `C11` | **Subprocessor transparency & change notice** | **AMBER** | Public pages evidence a public subprocessor list, but advance change-notice/objection timelines were not confirmed. <br>*"`No data is ever shared with third parties, except for the purposes of providing the service (see our sub-processor list for details).`"* | [buttondown.com/legal/gdpr-eu-compliance](https://buttondown.com/legal/gdpr-eu-compliance) · [buttondown.com/legal/data-processing-agreement](https://buttondown.com/legal/data-processing-agreement) · [buttondown.com/legal/subprocessors](https://buttondown.com/legal/subprocessors) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **N/A** | Not applicable — supplier evaluated as non-AI (--no-ai). | — |
| `C13` | **Zero-data-retention (ZDR) availability** | **N/A** | Not applicable — supplier evaluated as non-AI (--no-ai). | — |
| `C14` | **Tool/connector read-vs-write permissions** | **N/A** | Not applicable — supplier evaluated as non-AI (--no-ai). | — |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **N/A** | Not applicable — supplier evaluated as non-AI (--no-ai). | — |
| `C16` | **Human-in-the-loop approval gates** | **N/A** | Not applicable — supplier evaluated as non-AI (--no-ai). | — |
| `C17` | **Autonomous action audit logs** | **N/A** | Not applicable — supplier evaluated as non-AI (--no-ai). | — |
| `C18` | **Third-party LLM / subprocessor chaining** | **N/A** | Not applicable — supplier evaluated as non-AI (--no-ai). | — |

## Targeted Follow-Up Questions (Prioritised)

1. **[C01 — ISO certifications & external attestations | AMBER]** Can Buttondown provide its latest SOC 2 Type II report, active ISO certificates (ISO 27001, 27701, 22301, 42001 where held) with scope statements, and most recent third-party penetration test executive summary under NDA?
2. **[C02 — Data residency & cross-border transfers | AMBER]** Where will our organisation's data be hosted and processed by Buttondown for Customer newsletter and product release announcements, is UK/EU data residency available, and which lawful cross-border transfer mechanism applies?
3. **[C05 — SSO / MFA & RBAC | AMBER]** Are SAML/OIDC SSO, enforced MFA, SCIM provisioning, and granular RBAC included on our target Buttondown plan without requiring an enterprise-only upgrade?
4. **[C10 — Data retention & deletion | AMBER]** What are Buttondown's exact retention periods and deletion SLAs for active customer data, logs, and backups upon user request or contract termination?
5. **[C11 — Subprocessor transparency & change notice | AMBER]** Where is Buttondown's complete subprocessor register maintained, how many days' advance notice is provided before onboarding new subprocessors, and how can our organisation subscribe and object?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 19:01 GMT** using polite public HTTP requests.

| Category | Platform | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| Trust & Security | — | `ok` | 200 | 5,009 | [buttondown.com](https://buttondown.com) | Fetched cleanly. |
| Vulnerability & Advisories | — | `ok` | 200 | 196 | [buttondown.com/.well-known/security.txt](https://buttondown.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Trust & Security | — | `ok` | 200 | 3,492 | [docs.buttondown.com/welcome-to-buttondown](https://docs.buttondown.com/welcome-to-buttondown) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 481 | [status.buttondown.com](https://status.buttondown.com) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,418 | [docs.buttondown.com/publishing-your-first-email](https://docs.buttondown.com/publishing-your-first-email) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 4,844 | [docs.buttondown.com/designing-your-email](https://docs.buttondown.com/designing-your-email) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 6,119 | [docs.buttondown.com/hosting-domain](https://docs.buttondown.com/hosting-domain) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 1,450 | [docs.buttondown.com/api-introduction](https://docs.buttondown.com/api-introduction) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 17,457 | [buttondown.com/legal/privacy](https://buttondown.com/legal/privacy) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 5,387 | [buttondown.com/legal/terms](https://buttondown.com/legal/terms) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 3,028 | [docs.buttondown.com/subscriber-dashboard](https://docs.buttondown.com/subscriber-dashboard) | Fetched cleanly. |
| Certifications & ISO | — | `ok` | 200 | 4,592 | [buttondown.com/legal/gdpr-eu-compliance](https://buttondown.com/legal/gdpr-eu-compliance) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 16,396 | [buttondown.com/legal/data-processing-agreement](https://buttondown.com/legal/data-processing-agreement) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 4,881 | [buttondown.com/features/paid-subscriptions](https://buttondown.com/features/paid-subscriptions) | Fetched cleanly. |
| Subprocessors | — | `ok` | 200 | 3,480 | [buttondown.com/legal/subprocessors](https://buttondown.com/legal/subprocessors) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 5,129 | [buttondown.com/legal/cookies](https://buttondown.com/legal/cookies) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,983 | [docs.buttondown.com/configuration-and-branding](https://docs.buttondown.com/configuration-and-branding) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,732 | [buttondown.com/alternatives/mailchimp](https://buttondown.com/alternatives/mailchimp) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 7,966 | [docs.buttondown.com/building-your-subscriber-base](https://docs.buttondown.com/building-your-subscriber-base) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,633 | [docs.buttondown.com/sharing-your-newsletter](https://docs.buttondown.com/sharing-your-newsletter) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 262 | [buttondown.com](https://buttondown.com) | Live TLS probe: TLSv1.3, HSTS=Yes. |
| Vulnerability & Advisories | — | `ok` | 200 | 137 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Buttondown&resultsPerPage=15) | Live NVD lookup complete: 0 product-matched CVE(s) out of 0 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 19:01 GMT · Public vendor evidence only.*
