# Supplier Risk Triage Brief — Figma

**Tier:** **Tier 3 (Fast-Track)** | **Primary URL:** [https://www.figma.com](https://www.figma.com) | **Assessed:** 2026-12-28 18:50 GMT

**Use case:** Public marketing wireframes and non-sensitive UI design prototyping  
**Context flags:** Sensitive data: `No` · Autonomous writes: `No` · AI/Agentic scope: `Applicable`

> **Tiering rationale:** Assigned Tier 3 (Fast-Track) because the use case involves neither sensitive data nor autonomous write actions.  
> **Recommended action:** Fast-track onboarding subject to standard SSO/access hygiene and resolving any material RED or high-priority Ask Vendor items.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **9** | **3** | **0** | **6** | **0** | **18 ok** / 0 blocked / 0 JS-shell (19 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages confirm SOC 2 Type II, ISO/IEC 27001, ISO/IEC 42001, Penetration Testing. <br>*"`Implementation of a comprehensive security program, including regular risk assessments, vulnerability scanning, and independent audits (e.g., SOC 2 Type 2, ISO 27001, and ISO 27018 certifications).`"* | [figma.com/legal/dpa](https://www.figma.com/legal/dpa/) · [figma.com/security](https://www.figma.com/security/) · [compliance.figma.com/d/figma-iso-iec-27001-2022-certi…](https://compliance.figma.com/d/figma-iso-iec-27001-2022-certificate/dvrqfS?lng=en) |
| `C02` | **Data residency & cross-border transfers** | **AMBER** | Public pages confirm cross-border transfer mechanisms, but regional data residency options were not fully detailed. <br>*"`These safeguards include implementing the Module 2 of European Commission’s Standard Contractual Clauses as issued on 4 June 2021 under Article 46(2) GDPR for transfers originating in the EEA, Switzerland (with amendments…`"* | [figma.com/legal/privacy](https://www.figma.com/legal/privacy/) · [figma.com/legal/dpa](https://www.figma.com/legal/dpa/) · [atlassian.com/legal/privacy-policy](https://www.atlassian.com/legal/privacy-policy) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, UK GDPR, SCCs terms. <br>*"`You can access Standard Contractual Clauses implemented into Figma's Customer DPA here.`"* | [figma.com/legal/privacy](https://www.figma.com/legal/privacy/) · [figma.com/legal/dpa](https://www.figma.com/legal/dpa/) · [atlassian.com/legal/product-terms](https://www.atlassian.com/legal/product-terms) |
| `C04` | **Incident / breach notification SLA** | **GREEN** | Public terms specify a security/breach notification SLA of 72 hours (within 72h threshold). <br>*"`Figma must notify Customer without undue delay and, where feasible, within 72 hours after becoming aware of a breach of Figma’s security leading to the accidental or unlawful destruction, loss, alteration, unauthorized…`"* | [figma.com/legal/dpa](https://www.figma.com/legal/dpa/) |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **AMBER** | Public pages confirm MFA/2FA, but full SSO + MFA + RBAC coverage was not confirmed. <br>*"`If you enable phone based two-factor authentication, we collect a phone number.`"* | [figma.com/legal/privacy](https://www.figma.com/legal/privacy/) · [figma.com/security](https://www.figma.com/security/) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages confirm encryption both in transit and at rest. <br>*"`Encryption of Customer Personal Data at rest and in transit (TLS/SSL and AES-256 or equivalent) and other measures consistent with industry standards.`"* | [figma.com/legal/dpa](https://www.figma.com/legal/dpa/) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Uptime SLA, Public Status Page. <br>*"`Measures to ensure the ongoing confidentiality, integrity, availability, and resilience of processing systems and services, including robust backup and disaster recovery plans.`"* | [figma.com/legal/dpa](https://www.figma.com/legal/dpa/) · [compliance.figma.com/d/figma-iso-iec-27001-2022-certi…](https://compliance.figma.com/d/figma-iso-iec-27001-2022-certificate/dvrqfS?lng=en) · [compliance.figma.com](https://compliance.figma.com/?certificationIds=iso-42001) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme. <br>*"`# Figma uses HackerOne for public disclosure. \| Acknowledgments: https://hackerone.com/figma/thanks \| Contact: https://hackerone.com/figma \| Expires: 2027-10-21T15:25:00.000Z`"* | [figma.com/.well-known/security.txt](https://www.figma.com/.well-known/security.txt) · [figma.com/security](https://www.figma.com/security/) · [compliance.figma.com/d/figma-iso-iec-27001-2022-certi…](https://compliance.figma.com/d/figma-iso-iec-27001-2022-certificate/dvrqfS?lng=en) |
| `C09` | **Public breach / CVE track record** | **AMBER** | Live NVD lookup matched 1 product CVE(s) (CVE-2025-56803); verify remediation and affected versions. <br>*"`CVE-2025-56803 [HIGH (CVSS 8.4), 2025-09-03]: Figma Desktop for Windows version 125.6.5 contains a command injection vulnerability in the local plugin loader. An attacker can execute arbitrary OS commands by setting a crafted…`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=figma&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies specify customer data retention periods and deletion/erasure timelines. <br>*"`Customer Personal Data is retained for the duration of the Agreement and deleted within 30 days post-termination, except where required by applicable Data Protection Law (as detailed in Section 5 (Deletion and Return of Customer…`"* | [figma.com/legal/dpa](https://www.figma.com/legal/dpa/) · [figma.com/legal/privacy](https://www.figma.com/legal/privacy/) · [atlassian.com/legal/privacy-policy](https://www.atlassian.com/legal/privacy-policy) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`Figma maintains an up-to-date list of Sub-processors, available at https://www.figma.com/sub-processors which contains details about Sub-processor functions, the location of processing, and a mechanism for Customers to subscribe…`"* | [figma.com/legal/dpa](https://www.figma.com/legal/dpa/) · [atlassian.com/legal/product-terms](https://www.atlassian.com/legal/product-terms) · [atlassian.com/legal/privacy-policy](https://www.atlassian.com/legal/privacy-policy) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **GREEN** | Public pages explicitly state business/API/customer data is not used to train AI models by default. <br>*"`Where artificial intelligence-enabled functionality (“AI services”) are available and enabled, Figma does not use personal information collected from Children to train, fine-tune, or otherwise develop or improve any AI services…`"* | [figma.com/legal/privacy](https://www.figma.com/legal/privacy/) · [figma.com/legal/ai-terms](https://www.figma.com/legal/ai-terms/) |
| `C13` | **Zero-data-retention (ZDR) availability** | **Ask Vendor** | No public documentation confirming or ruling out zero-data-retention (ZDR) for AI inputs/outputs was found in the fetched pages. | — |
| `C14` | **Tool/connector read-vs-write permissions** | **Ask Vendor** | No public documentation detailing read-vs-write permission scoping for tools, connectors, or API tokens was found in the fetched pages. | — |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **Ask Vendor** | No public technical documentation on prompt-injection mitigations or untrusted-data isolation boundaries was found in the fetched pages. | — |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **Ask Vendor** | No public documentation describing customer-accessible audit logs for user or autonomous actions was found in the fetched pages. | — |
| `C18` | **Third-party LLM / subprocessor chaining** | **Ask Vendor** | No public disclosure clarifying third-party LLM providers or AI subprocessor chaining was found in the fetched pages. | — |

## Targeted Follow-Up Questions (Prioritised)

1. **[C13 — Zero-data-retention (ZDR) availability | Ask Vendor]** Is Zero-Data-Retention (ZDR) available for Figma on our target tier for Public marketing wireframes and non-sensitive UI design prototyping, which endpoints or features are excluded (e.g. abuse-monitoring logs), and what contractual addendum is required?
2. **[C17 — Autonomous action audit logs | Ask Vendor]** Do Figma's audit logs record every automated/agentic tool invocation (actor, target, payload summary, timestamp), how long are logs retained, and can they stream to our SIEM?
3. **[C18 — Third-party LLM / subprocessor chaining | Ask Vendor]** Which third-party LLM or AI model providers receive customer data when using Figma for Public marketing wireframes and non-sensitive UI design prototyping, can model routing be pinned, and do downstream providers enforce ZDR and non-training terms?
4. **[C14 — Tool/connector read-vs-write permissions | Ask Vendor]** Can Figma's connectors, integrations, and API tokens be restricted to least-privilege read-only scopes, and how are write permissions isolated for Public marketing wireframes and non-sensitive UI design prototyping?
5. **[C15 — Untrusted-data & prompt-injection boundaries | Ask Vendor]** What architectural controls does Figma enforce to prevent indirect prompt injection and isolate untrusted external content from privileged actions in Public marketing wireframes and non-sensitive UI design prototyping?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 18:50 GMT** using polite public HTTP requests.

| Category | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Resilience & Status | `ok` | 200 | 5,262 | [status.figma.com](https://status.figma.com/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 58,310 | [figma.com/legal/privacy](https://www.figma.com/legal/privacy/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 27,590 | [figma.com/legal/dpa](https://www.figma.com/legal/dpa/) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 7,666 | [figma.com/security](https://www.figma.com/security/) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 4,382 | [figma.com](https://www.figma.com) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 256 | [figma.com/.well-known/security.txt](https://www.figma.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Privacy & DPA | `ok` | 200 | 29,723 | [atlassian.com/legal/product-terms](https://www.atlassian.com/legal/product-terms) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 68,421 | [atlassian.com/legal/privacy-policy](https://www.atlassian.com/legal/privacy-policy) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 2,456 | [compliance.figma.com/d/figma-iso-iec-27001-2022-certi…](https://compliance.figma.com/d/figma-iso-iec-27001-2022-certificate/dvrqfS?lng=en) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 2,456 | [compliance.figma.com](https://compliance.figma.com/?certificationIds=iso-42001) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 3,469 | [figma.com/legal/privacy-trust-center](https://www.figma.com/legal/privacy-trust-center/) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 2,456 | [compliance.figma.com/d/figma-soc-2-type-ii-report/OaN9KY](https://compliance.figma.com/d/figma-soc-2-type-ii-report/OaN9KY?lng=en) | Fetched cleanly. |
| AI Governance | `ok` | 200 | 12,943 | [figma.com/legal/ai-terms](https://www.figma.com/legal/ai-terms/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 13,749 | [figma.com/legal/developer-terms](https://www.figma.com/legal/developer-terms/) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 2,456 | [compliance.figma.com](https://compliance.figma.com/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 3,702 | [figma.com/legal](https://www.figma.com/legal/) | Fetched cleanly. |
| Resilience & Status | `ok` | 200 | 25,626 | [status.figma.com/history.atom](https://status.figma.com/history.atom) | Fetched cleanly. |
| Trust & Security | `error` | 200 | 0 | [static.figma.com/uploads/2ddcdb892cd3482b4ed1d1f2…](https://static.figma.com/uploads/2ddcdb892cd3482b4ed1d1f200c518729af5bc19.pdf) | Expected PDF but response did not have a valid %PDF header. |
| Vulnerability & Advisories | `ok` | 200 | 394 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=figma&resultsPerPage=15) | Live NVD lookup complete: 1 product-matched CVE(s) out of 6 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 18:50 GMT · Public vendor evidence only.*
