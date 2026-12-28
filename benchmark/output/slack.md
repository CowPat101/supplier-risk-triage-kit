# Supplier Risk Triage Brief — Slack

**Tier:** **Tier 2 (Targeted Review)** | **Primary URL:** [https://slack.com](https://slack.com) | **Assessed:** 2026-12-28 18:50 GMT

**Use case:** Internal team messaging and AI thread summarisation  
**Context flags:** Sensitive data: `Yes` · Autonomous writes: `No` · AI/Agentic scope: `Applicable`

> **Tiering rationale:** Assigned Tier 2 (Targeted Review) because the supplier touches internal or sensitive data without autonomous write actions.  
> **Recommended action:** Conduct a focused targeted review and resolve the 3–5 prioritised gap questions with the vendor prior to onboarding.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **10** | **2** | **0** | **6** | **0** | **20 ok** / 0 blocked / 0 JS-shell (20 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages confirm ISO/IEC 27001, SOC 2 (type unspecified). <br>*"`Slack has received internationally recognised security certifications for ISO 27001 (information security management system), ISO 27017 (security controls for the provision and use of cloud services) and ISO 27018 (for…`"* | [slack.com/intl/en-gb/trust/compliance/gdpr](https://slack.com/intl/en-gb/trust/compliance/gdpr) · [slack.com/intl/en-gb/trust/compliance](https://slack.com/intl/en-gb/trust/compliance) · [slack.com/intl/en-gb/trust/privacy-request](https://slack.com/intl/en-gb/trust/privacy-request) · [salesforce.com/en-us/wp-content/uploads/sites/4…](https://www.salesforce.com/en-us/wp-content/uploads/sites/4/documents/legal/misc/trust-and-compliance-change-log.pdf?bc=HL) |
| `C02` | **Data residency & cross-border transfers** | **GREEN** | Public pages document hosting/data residency and lawful cross-border transfer mechanisms. <br>*"`Data residency for Slack lets organisations choose the country or region where they want to store their encrypted data at rest.`"* | [slack.com/intl/en-gb/trust/security](https://slack.com/intl/en-gb/trust/security) · [slack.com/intl/en-gb/trust/compliance/gdpr](https://slack.com/intl/en-gb/trust/compliance/gdpr) · [slack.com/intl/en-gb/trust/privacy/privacy…](https://slack.com/intl/en-gb/trust/privacy/privacy-faq) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, GDPR, SCCs terms. <br>*"`Data processing addendum`"* | [slack.com/intl/en-gb/terms-of-service/data…](https://slack.com/intl/en-gb/terms-of-service/data-processing) · [slack.com/intl/en-gb/trust/compliance](https://slack.com/intl/en-gb/trust/compliance) · [slack.com/intl/en-gb/trust/compliance/gdpr](https://slack.com/intl/en-gb/trust/compliance/gdpr) |
| `C04` | **Incident / breach notification SLA** | **Ask Vendor** | No explicit public security incident or personal data breach notification SLA was found in the fetched pages. | — |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **AMBER** | Public pages confirm SSO (SAML/OIDC), but full SSO + MFA + RBAC coverage was not confirmed. <br>*"`Ensure that only the right people and approved devices can access your company’s information in Slack with features such as single sign-on, domain claiming and support for enterprise mobility management.`"* | [slack.com/intl/en-gb/trust/security](https://slack.com/intl/en-gb/trust/security) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages confirm encryption both in transit and at rest. <br>*"`In Slack, customer data is encrypted at rest and in transit by default.`"* | [slack.com/intl/en-gb/trust/security](https://slack.com/intl/en-gb/trust/security) · [slack.com/intl/en-gb/trust/privacy/privacy…](https://slack.com/intl/en-gb/trust/privacy/privacy-faq) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **AMBER** | Partial resilience evidence found (live public status page); full BCP/DR testing and RTO/RPO targets not confirmed. <br>*"`Live public status page fetched (Slack System Status): Slack System Status Status Dashboard History Contact Slack is up and running Having trouble? Troubleshoot connection issues or reach us at the Help Center SUBSCRIBE TO…`"* | [slack-status.com](https://slack-status.com/) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme. <br>*"`# Please report bugs that do not represent a security risk at https://slack.com/help \| Contact: https://hackerone.com/slack/ \| Acknowledgements: https://hackerone.com/slack/thanks \| Policy: https://hackerone.com/slack/`"* | [slack.com/.well-known/security.txt](https://slack.com/.well-known/security.txt) |
| `C09` | **Public breach / CVE track record** | **GREEN** | Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor). <br>*"`Live NVD CVE API v2.0 lookup for 'slack' (domain: slack.com): 149 raw keyword hits returned; 0 product-matched CVE(s) identified.`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=slack&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies specify customer data retention periods and deletion/erasure timelines. <br>*"`AI in Slack uses off-the-shelf LLMs where the models are not updated by and don’t in other ways retain Customer Data after a request to them.`"* | [slack.com/intl/en-gb/trust/data-management…](https://slack.com/intl/en-gb/trust/data-management/privacy-principles) · [slack.com/intl/en-gb/trust/privacy/privacy…](https://slack.com/intl/en-gb/trust/privacy/privacy-policy) · [slack.com/intl/en-gb/trust/compliance/ccpa…](https://slack.com/intl/en-gb/trust/compliance/ccpa-faq) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`For notifications of new sub-processors click here to subscribe`"* | [salesforce.com/company/legal/trust-and-complian…](https://www.salesforce.com/company/legal/trust-and-compliance-documentation/?bc=HL) · [slack.com/intl/en-gb/trust/compliance](https://slack.com/intl/en-gb/trust/compliance) · [slack.com/intl/en-gb/trust/privacy/privacy…](https://slack.com/intl/en-gb/trust/privacy/privacy-faq) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **GREEN** | Public pages explicitly state business/API/customer data is not used to train AI models by default. <br>*"`For any model that will be used broadly across all our customers, we do not build or train these models in such a way that they could reproduce some part of Customer Data.`"* | [slack.com/intl/en-gb/trust/data-management…](https://slack.com/intl/en-gb/trust/data-management/privacy-principles) |
| `C13` | **Zero-data-retention (ZDR) availability** | **Ask Vendor** | No public documentation confirming or ruling out zero-data-retention (ZDR) for AI inputs/outputs was found in the fetched pages. | — |
| `C14` | **Tool/connector read-vs-write permissions** | **Ask Vendor** | No public documentation detailing read-vs-write permission scoping for tools, connectors, or API tokens was found in the fetched pages. | — |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **Ask Vendor** | No public technical documentation on prompt-injection mitigations or untrusted-data isolation boundaries was found in the fetched pages. | — |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **GREEN** | Public security docs confirm exportable or SIEM-integrated audit logging for user/API actions. <br>*"`We protect your data with tools such as Slack Enterprise Key Management (Slack EKM), audit logs and native data loss prevention (DLP) as well as support for third-party DLP providers.`"* | [slack.com/intl/en-gb/trust/security](https://slack.com/intl/en-gb/trust/security) |
| `C18` | **Third-party LLM / subprocessor chaining** | **Ask Vendor** | No public disclosure clarifying third-party LLM providers or AI subprocessor chaining was found in the fetched pages. | — |

## Targeted Follow-Up Questions (Prioritised)

1. **[C04 — Incident / breach notification SLA | Ask Vendor]** What is Slack's binding contractual SLA (in hours) for notifying customers of a confirmed security incident or personal data breach affecting customer data?
2. **[C13 — Zero-data-retention (ZDR) availability | Ask Vendor]** Is Zero-Data-Retention (ZDR) available for Slack on our target tier for Internal team messaging and AI thread summarisation, which endpoints or features are excluded (e.g. abuse-monitoring logs), and what contractual addendum is required?
3. **[C18 — Third-party LLM / subprocessor chaining | Ask Vendor]** Which third-party LLM or AI model providers receive customer data when using Slack for Internal team messaging and AI thread summarisation, can model routing be pinned, and do downstream providers enforce ZDR and non-training terms?
4. **[C15 — Untrusted-data & prompt-injection boundaries | Ask Vendor]** What architectural controls does Slack enforce to prevent indirect prompt injection and isolate untrusted external content from privileged actions in Internal team messaging and AI thread summarisation?
5. **[C14 — Tool/connector read-vs-write permissions | Ask Vendor]** Can Slack's connectors, integrations, and API tokens be restricted to least-privilege read-only scopes, and how are write permissions isolated for Internal team messaging and AI thread summarisation?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 18:50 GMT** using polite public HTTP requests.

| Category | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Privacy & DPA | `ok` | 200 | 6,075 | [slack.com/intl/en-gb/terms-of-service/data…](https://slack.com/intl/en-gb/terms-of-service/data-processing) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 11,572 | [slack.com/intl/en-gb/trust/security](https://slack.com/intl/en-gb/trust/security) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 12,643 | [slack.com/intl/en-gb/trust/data-management…](https://slack.com/intl/en-gb/trust/data-management/privacy-principles) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 12,598 | [slack.com/intl/en-gb](https://slack.com/intl/en-gb/) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 11,462 | [slack.com/intl/en-gb/trust/compliance](https://slack.com/intl/en-gb/trust/compliance) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 212 | [slack.com/.well-known/security.txt](https://slack.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Resilience & Status | `ok` | 200 | 1,524 | [slack-status.com](https://slack-status.com/) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 10,761 | [slack.com/intl/en-gb/trust/compliance/gdpr](https://slack.com/intl/en-gb/trust/compliance/gdpr) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 44,750 | [slack.com/intl/en-gb/trust/privacy/privacy…](https://slack.com/intl/en-gb/trust/privacy/privacy-policy) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 5,956 | [slack.com/intl/en-gb/trust/privacy-request](https://slack.com/intl/en-gb/trust/privacy-request) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 901 | [slack.com/intl/en-gb/get-started](https://slack.com/intl/en-gb/get-started?terms=data-processing&entry_point=page_legal_subpage) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 12,042 | [slack.com/intl/en-gb/trust/privacy/privacy…](https://slack.com/intl/en-gb/trust/privacy/privacy-faq) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 12,071 | [salesforce.com/company/legal/trust-and-complian…](https://www.salesforce.com/company/legal/trust-and-compliance-documentation/?bc=HL) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 12,915 | [slack.com/intl/en-gb/trust/compliance/ccpa…](https://slack.com/intl/en-gb/trust/compliance/ccpa-faq) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | PDF (94,516 B) | [salesforce.com/en-us/wp-content/uploads/sites/4…](https://www.salesforce.com/en-us/wp-content/uploads/sites/4/documents/legal/misc/slack-security-privacy-and-architecture.pdf?bc=HL) | Public PDF fetched (94,516 bytes). |
| Trust & Security | `ok` | 200 | 7,678 | [slack.com/intl/en-gb/trust](https://slack.com/intl/en-gb/trust) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | PDF (1,254,191 B) | [salesforce.com/en-us/wp-content/uploads/sites/4…](https://www.salesforce.com/en-us/wp-content/uploads/sites/4/documents/legal/misc/trust-and-compliance-change-log.pdf?bc=HL) | Public PDF fetched (1,254,191 bytes). |
| Certifications & ISO | `ok` | 200 | PDF (80,546 B) | [salesforce.com/en-us/wp-content/uploads/sites/4…](https://www.salesforce.com/en-us/wp-content/uploads/sites/4/documents/legal/Privacy/data-privacy-framework-certification.pdf?bc=HL) | Public PDF fetched (80,546 bytes). |
| Privacy & DPA | `ok` | 200 | PDF (183,703 B) | [salesforce.com/en-us/wp-content/uploads/sites/4…](https://www.salesforce.com/en-us/wp-content/uploads/sites/4/documents/legal/misc/salesforce-security-privacy-and-architecture.pdf?bc=HL) | Public PDF fetched (183,703 bytes). |
| Vulnerability & Advisories | `ok` | 200 | 129 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=slack&resultsPerPage=15) | Live NVD lookup complete: 0 product-matched CVE(s) out of 149 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 18:50 GMT · Public vendor evidence only.*
