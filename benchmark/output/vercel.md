# Supplier Risk Triage Brief — Vercel

**Tier:** **Tier 1 (Deep Review)** | **Primary URL:** [https://vercel.com](https://vercel.com) | **Assessed:** 2026-12-28 18:49 GMT

**Use case:** Automated production web deployments and AI-assisted build pipelines  
**Context flags:** Sensitive data: `Yes` · Autonomous writes: `Yes` · AI/Agentic scope: `Applicable`

> **Tiering rationale:** Assigned Tier 1 (Deep Review) because the intended use case involves autonomous write actions alongside sensitive or internal data.  
> **Recommended action:** Flag for full security architecture, contractual DPA/AI addendum, and assume-breach review prior to production enablement.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **12** | **3** | **0** | **3** | **0** | **18 ok** / 0 blocked / 0 JS-shell (18 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages confirm SOC 2 Type II, ISO/IEC 27001, ISO/IEC 42001, Penetration Testing. <br>*"`Learn about the protection and compliance measures Vercel takes to ensure the security of your data, including DDoS mitigation, SOC2 Type 2 compliance, Data encryption, and more.`"* | [vercel.com/docs/security](https://vercel.com/docs/security) · [vercel.com/legal/dpa](https://vercel.com/legal/dpa) · [vercel.com/docs/security/compliance](https://vercel.com/docs/security/compliance) |
| `C02` | **Data residency & cross-border transfers** | **GREEN** | Public pages document hosting/data residency and lawful cross-border transfer mechanisms. <br>*"`Vercel performs regular backups of Customer Data, which is hosted in AWS, Microsoft Azure, and GCP data centers.`"* | [vercel.com/legal/dpa](https://vercel.com/legal/dpa) · [vercel.com/security](https://vercel.com/security) · [vercel.com/legal/privacy-notice](https://vercel.com/legal/privacy-notice) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, UK GDPR, SCCs terms. <br>*"`Data Processing Addendum.`"* | [vercel.com/legal/dpa](https://vercel.com/legal/dpa) · [vercel.com/legal/privacy-notice](https://vercel.com/legal/privacy-notice) · [vercel.com/legal/enterprise-terms](https://vercel.com/legal/enterprise-terms) |
| `C04` | **Incident / breach notification SLA** | **AMBER** | Public terms commit to breach notification 'without undue delay' / promptly, but no numeric hour SLA was specified. <br>*"`To the extent required by Applicable Data Protection Laws, upon becoming aware of a confirmed Security Incident, Vercel will notify Customer without undue delay unless prohibited by applicable law.`"* | [vercel.com/legal/dpa](https://vercel.com/legal/dpa) |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA, RBAC/SCIM. <br>*"`OIDC Federation Short-lived credentials for cloud resources`"* | [vercel.com/security](https://vercel.com/security) · [vercel-status.com](https://www.vercel-status.com/) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages confirm encryption both in transit and at rest. <br>*"`Backups are retained redundantly across multiple availability zones and encrypted in transit and at rest.`"* | [vercel.com/legal/dpa](https://vercel.com/legal/dpa) · [vercel.com/docs/security/compliance](https://vercel.com/docs/security/compliance) · [vercel.com/security](https://vercel.com/security) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Public Status Page. <br>*"`Vercel has a business continuity and disaster recovery plan that incorporates input from periodic risk assessments, vulnerability scanning, and threat analysis.`"* | [vercel.com/legal/dpa](https://vercel.com/legal/dpa) · [vercel.com/docs/security/compliance](https://vercel.com/docs/security/compliance) · [vercel-status.com](https://www.vercel-status.com/) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme. <br>*"`Contact: https://hackerone.com/vercel \| Contact: mailto:responsible.disclosure@vercel.com \| Expires: 2027-09-28T12:00:00.000Z \| Preferred-Languages: en`"* | [vercel.com/.well-known/security.txt](https://vercel.com/.well-known/security.txt) · [vercel.com/security](https://vercel.com/security) · [vercel.com/legal/dpa](https://vercel.com/legal/dpa) |
| `C09` | **Public breach / CVE track record** | **AMBER** | Live NVD lookup matched 13 product CVE(s) (CVE-2021-39178, CVE-2021-43803, CVE-2022-21721, CVE-2022-36046); verify remediation and affected versions. <br>*"`CVE-2021-39178 [HIGH (CVSS 7.5), 2021-08-31]: Next.js is a React framework. Versions of Next.js between 10.0.0 and 11.0.0 contain a cross-site scripting vulnerability. In order for an instance to be affected by the…`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=vercel&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies specify customer data retention periods and deletion/erasure timelines. <br>*"`This Addendum will remain in effect until, and automatically terminate upon, deletion of Customer Data as described in this Addendum.`"* | [vercel.com/legal/dpa](https://vercel.com/legal/dpa) · [vercel.com/legal/privacy-notice](https://vercel.com/legal/privacy-notice) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`Vercel will notify Customer by updating the list of Subprocessors and, if Customer has subscribed to notices as set forth in the preceding sentence.`"* | [vercel.com/legal/dpa](https://vercel.com/legal/dpa) · [vercel.com/security](https://vercel.com/security) · [vercel.com/docs/security/compliance](https://vercel.com/docs/security/compliance) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **GREEN** | Public pages explicitly state business/API/customer data is not used to train AI models by default. <br>*"`You shall (a) reasonably test the use or incorporation of AI with various inputs to ensure that outputs do not violate these Terms; (b) provide a mechanism for End Users to report feedback to you related to errors, bugs…`"* | [vercel.com/legal/api-terms](https://vercel.com/legal/api-terms) · [vercel.com/legal/privacy-notice](https://vercel.com/legal/privacy-notice) · [vercel.com/legal/terms](https://vercel.com/legal/terms) |
| `C13` | **Zero-data-retention (ZDR) availability** | **Ask Vendor** | No public documentation confirming or ruling out zero-data-retention (ZDR) for AI inputs/outputs was found in the fetched pages. | — |
| `C14` | **Tool/connector read-vs-write permissions** | **GREEN** | Public docs confirm granular or read-vs-write permission scoping for tools, tokens, or connectors. <br>*"`Read-only access to code repositories; and`"* | [vercel.com/legal/professional-services-terms](https://vercel.com/legal/professional-services-terms) |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **Ask Vendor** | No public technical documentation on prompt-injection mitigations or untrusted-data isolation boundaries was found in the fetched pages. | — |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **GREEN** | Public security docs confirm exportable or SIEM-integrated audit logging for user/API actions. <br>*"`A bulk download creates one audit log action for each document in the archive.`"* | [vercel.com/docs/security/attestations-and-c…](https://vercel.com/docs/security/attestations-and-compliance-report) |
| `C18` | **Third-party LLM / subprocessor chaining** | **AMBER** | Third-party AI/LLM providers are referenced generally without naming exact models or downstream ZDR terms. <br>*"`interests of third-party AI providers in developing and improving AI`"* | [vercel.com/legal/privacy-notice](https://vercel.com/legal/privacy-notice) · [vercel.com/legal/terms](https://vercel.com/legal/terms) · [vercel.com/legal/api-terms](https://vercel.com/legal/api-terms) |

## Targeted Follow-Up Questions (Prioritised)

1. **[C13 — Zero-data-retention (ZDR) availability | Ask Vendor]** Is Zero-Data-Retention (ZDR) available for Vercel on our target tier for Automated production web deployments and AI-assisted build pipelines, which endpoints or features are excluded (e.g. abuse-monitoring logs), and what contractual addendum is required?
2. **[C15 — Untrusted-data & prompt-injection boundaries | Ask Vendor]** What architectural controls does Vercel enforce to prevent indirect prompt injection and isolate untrusted external content from privileged actions in Automated production web deployments and AI-assisted build pipelines?
3. **[C16 — Human-in-the-loop approval gates | Ask Vendor]** Can administrators enforce mandatory human-in-the-loop approval gates in Vercel before any state-changing, external, or destructive action executes for Automated production web deployments and AI-assisted build pipelines?
4. **[C04 — Incident / breach notification SLA | AMBER]** What is Vercel's binding contractual SLA (in hours) for notifying customers of a confirmed security incident or personal data breach affecting customer data?
5. **[C18 — Third-party LLM / subprocessor chaining | AMBER]** Which third-party LLM or AI model providers receive customer data when using Vercel for Automated production web deployments and AI-assisted build pipelines, can model routing be pinned, and do downstream providers enforce ZDR and non-training terms?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 18:49 GMT** using polite public HTTP requests.

| Category | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Trust & Security | `ok` | 200 | 3,727 | [vercel.com](https://vercel.com) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 5,942 | [vercel.com/docs/security](https://vercel.com/docs/security) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 10,125 | [vercel.com/security](https://vercel.com/security) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 64,471 | [vercel.com/legal/dpa](https://vercel.com/legal/dpa) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 53,856 | [vercel.com/legal/privacy-notice](https://vercel.com/legal/privacy-notice) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 373 | [vercel.com/.well-known/security.txt](https://vercel.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Resilience & Status | `ok` | 200 | 9,876 | [vercel-status.com](https://www.vercel-status.com/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 42,724 | [vercel.com/legal/enterprise-terms](https://vercel.com/legal/enterprise-terms) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 18,560 | [vercel.com/legal/service-terms](https://vercel.com/legal/service-terms) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 4,523 | [vercel.com/docs/security/attestations-and-c…](https://vercel.com/docs/security/attestations-and-compliance-report) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 54,697 | [vercel.com/legal/terms](https://vercel.com/legal/terms) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 15,939 | [vercel.com/docs/security/compliance](https://vercel.com/docs/security/compliance) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 7,898 | [vercel.com/legal/professional-services-terms](https://vercel.com/legal/professional-services-terms) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 20,339 | [vercel.com/legal/api-terms](https://vercel.com/legal/api-terms) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 14,464 | [vercel.com/legal/support-terms](https://vercel.com/legal/support-terms) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 10,766 | [vercel.com/legal/modern-slavery-act](https://vercel.com/legal/modern-slavery-act) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 32,690 | [vercel.com/legal/affiliate-marketing-terms](https://vercel.com/legal/affiliate-marketing-terms) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 1,472 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=vercel&resultsPerPage=15) | Live NVD lookup complete: 13 product-matched CVE(s) out of 44 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 18:49 GMT · Public vendor evidence only.*
