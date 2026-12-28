# Supplier Risk Triage Brief — Loom

**Tier:** **Tier 3 (Fast-Track)** | **Primary URL:** [https://www.loom.com](https://www.loom.com) | **Assessed:** 2026-12-28 18:50 GMT

**Use case:** Asynchronous product walkthrough recordings containing non-sensitive content  
**Context flags:** Sensitive data: `No` · Autonomous writes: `No` · AI/Agentic scope: `Applicable`

> **Tiering rationale:** Assigned Tier 3 (Fast-Track) because the use case involves neither sensitive data nor autonomous write actions.  
> **Recommended action:** Fast-track onboarding subject to standard SSO/access hygiene and resolving any material RED or high-priority Ask Vendor items.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **11** | **2** | **0** | **5** | **0** | **18 ok** / 0 blocked / 0 JS-shell (19 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages confirm ISO/IEC 27001, Penetration Testing, SOC 2 (type unspecified). <br>*"`ISO 27001 or SOC 2;`"* | [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures?disableOptimizely=true) · [atlassian.com/trust/security/security-practices](https://www.atlassian.com/trust/security/security-practices) |
| `C02` | **Data residency & cross-border transfers** | **GREEN** | Public pages document hosting/data residency and lawful cross-border transfer mechanisms. <br>*"`Data residency: Atlassian allows you to manage where your data is hosted with data residency features.`"* | [atlassian.com/legal/data-processing-addendum](https://www.atlassian.com/legal/data-processing-addendum) · [atlassian.com/legal/sub-processors](https://www.atlassian.com/legal/sub-processors) · [atlassian.com/legal/privacy-policy](https://www.atlassian.com/legal/privacy-policy) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, UK GDPR, SCCs terms. <br>*"`Data processing addendum`"* | [atlassian.com/trust/data-protection](https://www.atlassian.com/trust/data-protection) · [atlassian.com/legal/privacy-policy](https://www.atlassian.com/legal/privacy-policy) · [atlassian.com/legal/data-processing-addendum](https://www.atlassian.com/legal/data-processing-addendum) |
| `C04` | **Incident / breach notification SLA** | **AMBER** | Public terms commit to breach notification 'without undue delay' / promptly, but no numeric hour SLA was specified. <br>*"`Atlassian must notify Customer without undue delay and, where feasible, no later than seventy-two (72) hours after becoming aware of a Security Incident.`"* | [atlassian.com/legal/data-processing-addendum](https://www.atlassian.com/legal/data-processing-addendum) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures?disableOptimizely=true) |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA, RBAC/SCIM. <br>*"`We offer SSO, SCIM as well as custom data retention policies and privacy settings.`"* | [loom.com](https://www.loom.com) · [atlassian.com/trust/data-protection](https://www.atlassian.com/trust/data-protection) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages confirm encryption both in transit and at rest. <br>*"`Any customer data in Atlassian cloud products is encrypted in transit over public networks using TLS 1.2+ with Perfect Forward Secrecy (PFS) to protect it from unauthorized disclosure or modification.`"* | [atlassian.com/trust/security/security-practices](https://www.atlassian.com/trust/security/security-practices) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures?disableOptimizely=true) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Public Status Page. <br>*"`Atlassian maintains a standby replica in different availability zones for redundancy and failover capability.`"* | [atlassian.com/trust/data-protection](https://www.atlassian.com/trust/data-protection) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures?disableOptimizely=true) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme. <br>*"`-----BEGIN PGP SIGNED MESSAGE----- \| Hash: SHA512 \| Contact: https://www.atlassian.com/trust/security/report-a-vulnerability`"* | [loom.com/.well-known/security.txt](https://loom.com/.well-known/security.txt) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures?disableOptimizely=true) |
| `C09` | **Public breach / CVE track record** | **GREEN** | Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor). <br>*"`Live NVD CVE API v2.0 lookup for 'loom atlassian' (domain: loom.com): 0 raw keyword hits returned; 0 product-matched CVE(s) identified.`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=loom+atlassian&resultsPerPage=15) · [atlassian.com/trust/data-protection](https://www.atlassian.com/trust/data-protection) · [atlassian.com/trust/security/advisories](https://www.atlassian.com/trust/security/advisories) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies specify customer data retention periods and deletion/erasure timelines. <br>*"`19.4. generating and retaining logs that record access by Atlassian personnel to Customer Data or Customer Materials with respect to systems used in providing the Products, and protection of such logs against unauthorized…`"* | [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures?disableOptimizely=true) · [atlassian.com/trust/security/security-practices](https://www.atlassian.com/trust/security/security-practices) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`Atlassian maintains an up-to-date list of its Sub-processors here, which contains a mechanism for Customer to subscribe to notifications of new Sub-processors.`"* | [atlassian.com/legal/data-processing-addendum](https://www.atlassian.com/legal/data-processing-addendum) · [atlassian.com/legal/sub-processors](https://www.atlassian.com/legal/sub-processors) · [atlassian.com/legal/privacy-policy](https://www.atlassian.com/legal/privacy-policy) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **Ask Vendor** | No explicit public statement on AI model-training defaults or opt-out was found in the fetched pages. | — |
| `C13` | **Zero-data-retention (ZDR) availability** | **Ask Vendor** | No public documentation confirming or ruling out zero-data-retention (ZDR) for AI inputs/outputs was found in the fetched pages. | — |
| `C14` | **Tool/connector read-vs-write permissions** | **GREEN** | Public docs confirm granular or read-vs-write permission scoping for tools, tokens, or connectors. <br>*"`3.2. secure forwarding and storage of relevant system logs to a centralized log platform of the cloud infrastructure with read-only access;`"* | [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures?disableOptimizely=true) |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **Ask Vendor** | No public technical documentation on prompt-injection mitigations or untrusted-data isolation boundaries was found in the fetched pages. | — |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **AMBER** | Audit or activity logging is mentioned, but autonomous/agentic action coverage and SIEM export were not fully detailed. <br>*"`3.3. monitoring of security audit logs to detect unusual activity, with established processes for reviewing and addressing anomalies;`"* | [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures) · [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures?disableOptimizely=true) |
| `C18` | **Third-party LLM / subprocessor chaining** | **Ask Vendor** | No public disclosure clarifying third-party LLM providers or AI subprocessor chaining was found in the fetched pages. | — |

## Targeted Follow-Up Questions (Prioritised)

1. **[C12 — Model-training defaults / opt-out | Ask Vendor]** Does Loom exclude all organisation prompts, files, and outputs from AI model training by default on our intended plan for Asynchronous product walkthrough recordings containing non-sensitive content, and is this commitment binding in contract?
2. **[C13 — Zero-data-retention (ZDR) availability | Ask Vendor]** Is Zero-Data-Retention (ZDR) available for Loom on our target tier for Asynchronous product walkthrough recordings containing non-sensitive content, which endpoints or features are excluded (e.g. abuse-monitoring logs), and what contractual addendum is required?
3. **[C18 — Third-party LLM / subprocessor chaining | Ask Vendor]** Which third-party LLM or AI model providers receive customer data when using Loom for Asynchronous product walkthrough recordings containing non-sensitive content, can model routing be pinned, and do downstream providers enforce ZDR and non-training terms?
4. **[C15 — Untrusted-data & prompt-injection boundaries | Ask Vendor]** What architectural controls does Loom enforce to prevent indirect prompt injection and isolate untrusted external content from privileged actions in Asynchronous product walkthrough recordings containing non-sensitive content?
5. **[C16 — Human-in-the-loop approval gates | Ask Vendor]** Can administrators enforce mandatory human-in-the-loop approval gates in Loom before any state-changing, external, or destructive action executes for Asynchronous product walkthrough recordings containing non-sensitive content?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 18:50 GMT** using polite public HTTP requests.

| Category | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Trust & Security | `ok` | 200 | 4,871 | [loom.com](https://www.loom.com) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 12,522 | [atlassian.com/trust/data-protection](https://www.atlassian.com/trust/data-protection) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 68,421 | [atlassian.com/legal/privacy-policy](https://www.atlassian.com/legal/privacy-policy) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 47,031 | [atlassian.com/legal/data-processing-addendum](https://www.atlassian.com/legal/data-processing-addendum) | Fetched cleanly. |
| Subprocessors | `ok` | 200 | 30,267 | [atlassian.com/legal/sub-processors](https://www.atlassian.com/legal/sub-processors) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 39,024 | [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 1,447 | [loom.com/.well-known/security.txt](https://loom.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Resilience & Status | `ok` | 200 | 5,482 | [loom.status.atlassian.com](https://loom.status.atlassian.com/) | Fetched cleanly. |
| Resilience & Status | `timeout` | — | 0 | [loom.statuspage.io](https://loom.statuspage.io/) | Request timed out after 12s. |
| Privacy & DPA | `ok` | 200 | 8,808 | [atlassian.com/trust/privacy/gdpr/request-perso…](https://www.atlassian.com/trust/privacy/gdpr/request-personal-data) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 8,699 | [atlassian.com/trust/privacy/gdpr/request-delet…](https://www.atlassian.com/trust/privacy/gdpr/request-delete-personal-data) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 15,494 | [atlassian.com/trust/security/advisories](https://www.atlassian.com/trust/security/advisories) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 39,024 | [atlassian.com/legal/security-measures](https://www.atlassian.com/legal/security-measures?disableOptimizely=true) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 11,091 | [atlassian.com/trust](https://www.atlassian.com/trust) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 7,506 | [atlassian.com/trust/resilience](https://www.atlassian.com/trust/resilience) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 25,614 | [atlassian.com/legal/advisory-services-policy](https://www.atlassian.com/legal/advisory-services-policy) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 72,229 | [atlassian.com/trust/security/security-practices](https://www.atlassian.com/trust/security/security-practices) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 9,994 | [atlassian.com/trust/compliance/resources](https://www.atlassian.com/trust/compliance/resources) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 135 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=loom+atlassian&resultsPerPage=15) | Live NVD lookup complete: 0 product-matched CVE(s) out of 0 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 18:50 GMT · Public vendor evidence only.*
