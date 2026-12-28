# Supplier Risk Triage Brief — Plausible

**Tier:** **Tier 3 (Fast-Track)** | **Primary URL:** [https://plausible.io](https://plausible.io) | **Assessed:** 2026-12-28 19:01 GMT (1.5s)

**Use case:** Privacy-friendly website traffic analytics  
**Context flags:** Sensitive data: `No` · Autonomous writes: `No` · AI/Agentic scope: `N/A (--no-ai)`  
**Live TLS/HTTPS posture:** TLSv1.3 · Issuer: Let's Encrypt / YR2 · Expires: Feb 16 12:41:40 2027 GMT (49d) · HSTS: No · HTTP→HTTPS: Yes

> **Tiering rationale:** Assigned Tier 3 (Fast-Track) because the use case involves neither sensitive data nor autonomous write actions.  
> **Recommended action:** Fast-track onboarding subject to standard SSO/access hygiene and resolving any material RED or high-priority Ask Vendor items.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **7** | **3** | **0** | **1** | **7** | **20 ok** / 0 blocked / 0 JS-shell / 0 PDF (21 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **Ask Vendor** | No verifiable public attestation of ISO 27001/27701/22301/42001, SOC 2 Type II, or independent penetration testing was found in the fetched pages. | — |
| `C02` | **Data residency & cross-border transfers** | **GREEN** | Public pages document hosting/data residency and lawful cross-border transfer mechanisms. <br>*"`Built and hosted in the EU.`"* | [plausible.io](https://plausible.io) · [plausible.io/docs](https://plausible.io/docs) · [plausible.io/docs/email-reports](https://plausible.io/docs/email-reports) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, GDPR, SCCs terms. <br>*"`Covers data policy, DPA, security overview and how Plausible is classified in vendor reviews.`"* | [plausible.io/docs/compliance](https://plausible.io/docs/compliance) · [plausible.io/paid-analytics-vs-free-ga](https://plausible.io/paid-analytics-vs-free-ga) · [plausible.io/dpa](https://plausible.io/dpa) |
| `C04` | **Incident / breach notification SLA** | **GREEN** | Public terms specify a security/breach notification SLA of 48 hours (within 72h threshold). <br>*"`Plausible Analytics will notify the customer of any data breach without undue delay (no later than 48 hours) and take appropriate mitigation steps.`"* | [plausible.io/dpa](https://plausible.io/dpa) |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA. <br>*"`Single Sign-On (SSO)`"* | [plausible.io](https://plausible.io) · [plausible.io/docs](https://plausible.io/docs) · [plausible.io/docs/change-email](https://plausible.io/docs/change-email) |
| `C06` | **Encryption in transit / at rest** | **AMBER** | Public pages confirm encryption in transit, but encryption at rest was not explicitly stated. <br>*"`Live TLS/HTTPS inspection on https://plausible.io: TLSv1.3; (TLS_AES_256_GCM_SHA384); certificate issued by Let's Encrypt / YR2, valid until Feb 16 12:41:40 2027 GMT; HSTS header not observed; HTTP redirects to HTTPS.`"* | [plausible.io](https://plausible.io) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **AMBER** | Partial resilience evidence found (live public status page); full BCP/DR testing and RTO/RPO targets not confirmed. <br>*"`Live public status page fetched (Plausible Analytics status): Welcome to Plausible Analytics status page for real-time and historical data on system performance. Status Maintenance Previous incidents Get in touch All services…`"* | [status.plausible.io](https://status.plausible.io) · [status.plausible.io/incidents](https://status.plausible.io/incidents) · [status.plausible.io/maintenance](https://status.plausible.io/maintenance) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Public disclosure channel verified (VDP / Bug Bounty). <br>*"`To report a security issue, follow our vulnerability disclosure program, which covers what's in scope and how to report.`"* | [plausible.io/docs/compliance](https://plausible.io/docs/compliance) |
| `C09` | **Public breach / CVE track record** | **GREEN** | Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor). <br>*"`Live NVD CVE API v2.0 lookup for 'Plausible' (domain: plausible.io): 55 raw keyword hits returned; 0 product-matched CVE(s) identified.`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Plausible&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **AMBER** | Customer deletion rights are stated, but concrete retention schedules and backup purge timelines were not confirmed. <br>*"`Delete your account`"* | [plausible.io/docs/change-email](https://plausible.io/docs/change-email) · [plausible.io/dpa](https://plausible.io/dpa) · [plausible.io/terms](https://plausible.io/terms) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`Plausible Analytics will notify the customer of changes to subprocessors via in-app notifications, email or blog.`"* | [plausible.io/dpa](https://plausible.io/dpa) · [plausible.io/privacy](https://plausible.io/privacy) |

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

1. **[C01 — ISO certifications & external attestations | Ask Vendor]** Can Plausible provide its latest SOC 2 Type II report, active ISO certificates (ISO 27001, 27701, 22301, 42001 where held) with scope statements, and most recent third-party penetration test executive summary under NDA?
2. **[C06 — Encryption in transit / at rest | AMBER]** Please confirm Plausible's exact cryptographic standards in transit and at rest (e.g. TLS 1.2+/AES-256), key rotation cadence, and whether customer-managed keys (CMEK) are supported.
3. **[C07 — Business continuity (BCP/DR) & uptime SLA | AMBER]** What are Plausible's contractual uptime SLA, Recovery Time Objective (RTO), and Recovery Point Objective (RPO), and how frequently are disaster recovery failovers tested?
4. **[C10 — Data retention & deletion | AMBER]** What are Plausible's exact retention periods and deletion SLAs for active customer data, logs, and backups upon user request or contract termination?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 19:01 GMT** using polite public HTTP requests.

| Category | Platform | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| Privacy & DPA | — | `ok` | 200 | 8,734 | [plausible.io](https://plausible.io) | Fetched cleanly. |
| Vulnerability & Advisories | — | `http_error` | 404 | 0 | [plausible.io/.well-known/security.txt](https://plausible.io/.well-known/security.txt) | HTTP 404 (Not Found). |
| Resilience & Status | — | `ok` | 200 | 293 | [status.plausible.io](https://status.plausible.io) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 6,614 | [plausible.io/docs](https://plausible.io/docs) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,658 | [plausible.io/docs/email-reports](https://plausible.io/docs/email-reports) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 5,009 | [plausible.io/docs/slack-reports](https://plausible.io/docs/slack-reports) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 3,307 | [plausible.io/docs/add-website](https://plausible.io/docs/add-website) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,586 | [plausible.io/docs/change-email](https://plausible.io/docs/change-email) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 9,528 | [plausible.io/privacy-focused-web-analytics](https://plausible.io/privacy-focused-web-analytics) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 308 | [status.plausible.io/incidents](https://status.plausible.io/incidents) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 300 | [status.plausible.io/maintenance](https://status.plausible.io/maintenance) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 4,001 | [plausible.io/docs/trial-to-paid](https://plausible.io/docs/trial-to-paid) | Fetched cleanly. |
| Certifications & ISO | — | `ok` | 200 | 4,936 | [plausible.io/docs/compliance](https://plausible.io/docs/compliance) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 3,944 | [plausible.io/docs/email-phone-link-tracking](https://plausible.io/docs/email-phone-link-tracking) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 10,173 | [plausible.io/paid-analytics-vs-free-ga](https://plausible.io/paid-analytics-vs-free-ga) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 10,713 | [plausible.io/cookieless-web-analytics](https://plausible.io/cookieless-web-analytics) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 11,400 | [plausible.io/dpa](https://plausible.io/dpa) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 10,022 | [plausible.io/privacy](https://plausible.io/privacy) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 10,679 | [plausible.io/terms](https://plausible.io/terms) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 217 | [plausible.io](https://plausible.io) | Live TLS probe: TLSv1.3, HSTS=No. |
| Vulnerability & Advisories | — | `ok` | 200 | 135 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Plausible&resultsPerPage=15) | Live NVD lookup complete: 0 product-matched CVE(s) out of 55 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 19:01 GMT · Public vendor evidence only.*
