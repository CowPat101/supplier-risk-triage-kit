# Supplier Risk Triage Brief — Plausible

**Tier:** **Tier 2 (Targeted Review)** | **Primary URL:** [https://plausible.io](https://plausible.io) | **Assessed:** 2026-12-28 19:42 GMT (6.3s)

**Use case:** Privacy-friendly website traffic analytics  
**Context flags:** Sensitive data: `No` · Autonomous writes: `No` · AI/Agentic scope: `N/A (--no-ai)`  
**Live TLS/HTTPS posture:** TLSv1.3 · Issuer: Let's Encrypt / YR2 · Expires: Feb 16 12:41:40 2027 GMT (49d) · HSTS: No · HTTP→HTTPS: Yes

> **Tiering rationale:** Auto-escalated from Tier 3 (Fast-Track) to Tier 2 (Targeted Review) despite --sensitive-data not being passed, because fetched public privacy documentation indicates: GDPR / UK GDPR Article 28 Data Processor role declared in public Privacy Notice/DPA.  
> **Recommended action:** Conduct a focused targeted review and resolve the 3–5 prioritised gap questions with the vendor prior to onboarding.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **10** | **1** | **0** | **0** | **7** | **24 ok** / 0 blocked / 0 JS-shell / 0 PDF (25 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **AMBER** | Self-claimed SOC 2 Type II, ISO/IEC 27001 stated in public web copy without a published certificate PDF, certificate number, certifying body/registrar, scope, or expiry date — request formal verification. <br>*"`Our SOC 2 Type II audit is in progress.`"* | [plausible.io/compliance](https://plausible.io/compliance) |
| `C02` | **Data residency & cross-border transfers** | **GREEN** | Public pages document hosting/data residency and lawful cross-border transfer mechanisms. <br>*"`Built and hosted in the EU.`"* | [plausible.io](https://plausible.io) · [plausible.io/security](https://plausible.io/security) · [plausible.io/privacy-focused-web-analytics](https://plausible.io/privacy-focused-web-analytics) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, GDPR, SCCs terms. <br>*"`Plausible Analytics Data Processing Agreement (DPA) that you agree to when you sign up for a Plausible Analytics product.`"* | [plausible.io/dpa](https://plausible.io/dpa) · [plausible.io/privacy-friendly-web-analytics](https://plausible.io/privacy-friendly-web-analytics) · [plausible.io/privacy](https://plausible.io/privacy) |
| `C04` | **Incident / breach notification SLA** | **GREEN** | Public terms specify a security/breach notification SLA of 48 hours (within 72h threshold). <br>*"`If a breach affects your data, we notify you without undue delay and no later than 48 hours after becoming aware of it.`"* | [plausible.io/security](https://plausible.io/security) · [plausible.io/dpa](https://plausible.io/dpa) |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA. <br>*"`Single Sign-On (SSO): for teams on Google Workspaces, Microsoft Entra, or Okta`"* | [plausible.io/docs](https://plausible.io/docs) · [plausible.io/security](https://plausible.io/security) · [plausible.io/compliance](https://plausible.io/compliance) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages (and live TLS check where run) confirm encryption both in transit and at rest. <br>*"`All data is encrypted in transit (TLS 1.2+)`"* | [plausible.io/security](https://plausible.io/security) · [plausible.io](https://plausible.io) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Public Status Page. <br>*"`Backups and disaster recovery`"* | [plausible.io/security](https://plausible.io/security) · [status.plausible.io](https://status.plausible.io) · [status.plausible.io/maintenance](https://status.plausible.io/maintenance) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Public disclosure channel verified (VDP / Bug Bounty). <br>*"`Details are available in our vulnerability disclosure program.`"* | [plausible.io/security](https://plausible.io/security) · [plausible.io/vulnerability-disclosure-program](https://plausible.io/vulnerability-disclosure-program) · [plausible.io/compliance](https://plausible.io/compliance) |
| `C09` | **Public breach / CVE track record** | **GREEN** | Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor). <br>*"`Live NVD CVE API v2.0 lookup for 'Plausible' (domain: plausible.io): 55 raw keyword hits returned; 0 product-matched CVE(s) identified.`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Plausible&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies specify customer data retention periods and deletion/erasure timelines. <br>*"`You can choose to delete your account and delete your site stats at any time.`"* | [plausible.io/dpa](https://plausible.io/dpa) · [plausible.io/data-policy](https://plausible.io/data-policy) · [plausible.io/security](https://plausible.io/security) |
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

1. **[C01 — ISO certifications & external attestations | AMBER]** Plausible references SOC 2 Type II, ISO/IEC 27001 on public web pages without a published certificate PDF; please provide the current certificate PDF(s), certifying body/registrar, certificate number, scope statement, and expiry date.
2. **[C03 — DPA / GDPR / UK GDPR terms | GREEN]** Will Plausible execute a Data Processing Addendum (DPA) incorporating GDPR, UK GDPR, EU Standard Contractual Clauses, and the UK International Data Transfer Addendum?
3. **[C02 — Data residency & cross-border transfers | GREEN]** Where will our organisation's data be hosted and processed by Plausible for Privacy-friendly website traffic analytics, is UK/EU data residency available, and which lawful cross-border transfer mechanism applies?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 19:42 GMT** using polite public HTTP requests.

| Category | Platform | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| Privacy & DPA | — | `ok` | 200 | 8,734 | [plausible.io](https://plausible.io) | Fetched cleanly. |
| Vulnerability & Advisories | — | `http_error` | 404 | 0 | [plausible.io/.well-known/security.txt](https://plausible.io/.well-known/security.txt) | HTTP 404 (Not Found). |
| Resilience & Status | — | `ok` | 200 | 293 | [status.plausible.io](https://status.plausible.io) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 6,614 | [plausible.io/docs](https://plausible.io/docs) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 11,035 | [plausible.io/security](https://plausible.io/security) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 9,528 | [plausible.io/privacy-focused-web-analytics](https://plausible.io/privacy-focused-web-analytics) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 11,400 | [plausible.io/dpa](https://plausible.io/dpa) | Fetched cleanly. |
| Vulnerability & Advisories | — | `ok` | 200 | 6,893 | [plausible.io/vulnerability-disclosure-program](https://plausible.io/vulnerability-disclosure-program) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 9,285 | [plausible.io/data-policy](https://plausible.io/data-policy) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 19,391 | [plausible.io/privacy-friendly-web-analytics](https://plausible.io/privacy-friendly-web-analytics) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 10,022 | [plausible.io/privacy](https://plausible.io/privacy) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 300 | [status.plausible.io/maintenance](https://status.plausible.io/maintenance) | Fetched cleanly. |
| Certifications & ISO | — | `ok` | 200 | 6,553 | [plausible.io/compliance](https://plausible.io/compliance) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 3,307 | [plausible.io/docs/add-website](https://plausible.io/docs/add-website) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,586 | [plausible.io/docs/change-email](https://plausible.io/docs/change-email) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,658 | [plausible.io/docs/email-reports](https://plausible.io/docs/email-reports) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 308 | [status.plausible.io/incidents](https://status.plausible.io/incidents) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,266 | [plausible.io/docs/general](https://plausible.io/docs/general) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 5,423 | [plausible.io/docs/change-domain-name](https://plausible.io/docs/change-domain-name) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 6,426 | [plausible.io/docs/script-extensions](https://plausible.io/docs/script-extensions) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,293 | [plausible.io/docs/reset-site-data](https://plausible.io/docs/reset-site-data) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 9,967 | [plausible.io/docs/custom-locations](https://plausible.io/docs/custom-locations) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,406 | [plausible.io/docs/visibility](https://plausible.io/docs/visibility) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 217 | [plausible.io](https://plausible.io) | Live TLS probe: TLSv1.3, HSTS=No. |
| Vulnerability & Advisories | — | `ok` | 200 | 135 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Plausible&resultsPerPage=15) | Live NVD lookup complete: 0 product-matched CVE(s) out of 55 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 19:42 GMT · Public vendor evidence only.*
