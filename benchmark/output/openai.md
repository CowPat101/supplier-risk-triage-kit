# Supplier Risk Triage Brief — OpenAI

**Tier:** **Tier 1 (Deep Review)** | **Primary URL:** [https://openai.com](https://openai.com) | **Assessed:** 2026-12-28 18:49 GMT

**Use case:** Autonomous coding and workflow agents connected to internal repositories and APIs  
**Context flags:** Sensitive data: `Yes` · Autonomous writes: `Yes` · AI/Agentic scope: `Applicable`

> **Tiering rationale:** Assigned Tier 1 (Deep Review) because the intended use case involves autonomous write actions alongside sensitive or internal data.  
> **Recommended action:** Flag for full security architecture, contractual DPA/AI addendum, and assume-breach review prior to production enablement.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **13** | **2** | **0** | **3** | **0** | **17 ok** / 0 blocked / 1 JS-shell (19 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages confirm SOC 2 Type II, ISO/IEC 27001, ISO/IEC 27701, ISO/IEC 42001, Penetration Testing. <br>*"`They’ve each successfully completed a SOC 2 Type 2 audit.`"* | [openai.com/enterprise-privacy](https://openai.com/enterprise-privacy/) · [trust.openai.com](https://trust.openai.com/) · [openai.com/security-and-privacy](https://openai.com/security-and-privacy/) |
| `C02` | **Data residency & cross-border transfers** | **GREEN** | Public pages document hosting/data residency and lawful cross-border transfer mechanisms. <br>*"`OpenAI business products also support a range of compliance and administrative features⁠⁠ such as audit logs⁠(opens in a new window), data residency for ChatGPT⁠(opens in a new window) and API⁠(opens in a new window), account…`"* | [openai.com/security-and-privacy](https://openai.com/security-and-privacy/) · [openai.com/policies/data-processing-addendum](https://openai.com/policies/data-processing-addendum/) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, UK GDPR, SCCs terms. <br>*"`Yes, we are able to execute a Data Processing Addendum (DPA) with customers for their use of ChatGPT Business, ChatGPT Enterprise, and the API in support of their compliance with GDPR and other privacy laws.`"* | [openai.com/enterprise-privacy](https://openai.com/enterprise-privacy/) · [openai.com/policies/data-processing-addendum](https://openai.com/policies/data-processing-addendum/) · [trust.openai.com](https://trust.openai.com/) |
| `C04` | **Incident / breach notification SLA** | **AMBER** | Public terms commit to breach notification 'without undue delay' / promptly, but no numeric hour SLA was specified. <br>*"`OpenAI will notify Customer without undue delay after becoming aware of any Personal Data Breach.`"* | [openai.com/policies/data-processing-addendum](https://openai.com/policies/data-processing-addendum/) |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **AMBER** | Public pages confirm SSO (SAML/OIDC), but full SSO + MFA + RBAC coverage was not confirmed. <br>*"`Enterprise-level authentication through SAML SSO`"* | [openai.com/enterprise-privacy](https://openai.com/enterprise-privacy/) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages confirm encryption both in transit and at rest. <br>*"`Your content is encrypted at rest and in transit between you and OpenAI, and between OpenAI and its service providers.`"* | [openai.com/security-and-privacy](https://openai.com/security-and-privacy/) · [openai.com/enterprise-privacy](https://openai.com/enterprise-privacy/) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Public Status Page. <br>*"`Business Continuity/Disaster Recovery (BC/DR) Policy`"* | [trust.openai.com](https://trust.openai.com/) · [trust.openai.com](https://trust.openai.com/?bs2cb=9e7499106794e973&itemName=application_security&itemUid=a5bb6b4d-c23b-4d4f-9da1-bedf5dc74ff5&source=click) · [trust.openai.com](https://trust.openai.com/?bs2cb=9e7499106794e973&itemName=endpoint_security&itemUid=a5bb6b4d-c23b-4d4f-9da1-bedf5dc74ff5&source=click) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme. <br>*"`-----BEGIN PGP SIGNED MESSAGE----- \| Hash: SHA512 \| #`"* | [openai.com/.well-known/security.txt](https://openai.com/.well-known/security.txt) · [openai.com/enterprise-privacy](https://openai.com/enterprise-privacy/) · [trust.openai.com](https://trust.openai.com/) |
| `C09` | **Public breach / CVE track record** | **GREEN** | Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor). <br>*"`Live NVD CVE API v2.0 lookup for 'openai' (domain: openai.com): 196 raw keyword hits returned; 0 product-matched CVE(s) identified.`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=openai&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies specify customer data retention periods and deletion/erasure timelines. <br>*"`Any deleted conversations are removed from our systems within 30 days, unless we are legally required to retain them.`"* | [openai.com/enterprise-privacy](https://openai.com/enterprise-privacy/) · [openai.com/policies/data-processing-addendum](https://openai.com/policies/data-processing-addendum/) · [openai.com/policies/row-privacy-policy](https://openai.com/policies/row-privacy-policy/) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`OpenAI will notify Customer of any changes to the Sub-Processor List via blog post, notification within the Services or other reasonable means, or via email if Customer subscribes to email notifications on the Sub-Processor List…`"* | [openai.com/policies/data-processing-addendum](https://openai.com/policies/data-processing-addendum/) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **GREEN** | Public pages explicitly state business/API/customer data is not used to train AI models by default. <br>*"`We do not train our models on your data by default`"* | [openai.com/enterprise-privacy](https://openai.com/enterprise-privacy/) |
| `C13` | **Zero-data-retention (ZDR) availability** | **GREEN** | Public documentation confirms Zero-Data-Retention (ZDR) or non-persistence of AI prompts/inputs. <br>*"`You can also request zero data retention (ZDR) for eligible endpoints if you have a qualifying use-case.`"* | [openai.com/enterprise-privacy](https://openai.com/enterprise-privacy/) |
| `C14` | **Tool/connector read-vs-write permissions** | **Ask Vendor** | No public documentation detailing read-vs-write permission scoping for tools, connectors, or API tokens was found in the fetched pages. | — |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **Ask Vendor** | No public technical documentation on prompt-injection mitigations or untrusted-data isolation boundaries was found in the fetched pages. | — |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **GREEN** | Public security docs confirm exportable or SIEM-integrated audit logging for user/API actions. <br>*"`Your organization has control over workspaces, and workspace admins can access an audit log of conversations and GPTs through the Enterprise Compliance API⁠⁠(opens in a new window). ​​Authorized OpenAI employees will only ever…`"* | [openai.com/enterprise-privacy](https://openai.com/enterprise-privacy/) · [openai.com/security-and-privacy](https://openai.com/security-and-privacy/) |
| `C18` | **Third-party LLM / subprocessor chaining** | **GREEN** | Public docs explicitly disclose downstream AI/LLM model providers or confirm first-party model hosting. <br>*"`Enterprise-grade ChatGPT connected to company data, powered by OpenAI’s models, products, and expertise.`"* | [openai.com/product-compliance-status](https://openai.com/product-compliance-status/) |

## Targeted Follow-Up Questions (Prioritised)

1. **[C15 — Untrusted-data & prompt-injection boundaries | Ask Vendor]** What architectural controls does OpenAI enforce to prevent indirect prompt injection and isolate untrusted external content from privileged actions in Autonomous coding and workflow agents connected to internal repositories and APIs?
2. **[C14 — Tool/connector read-vs-write permissions | Ask Vendor]** Can OpenAI's connectors, integrations, and API tokens be restricted to least-privilege read-only scopes, and how are write permissions isolated for Autonomous coding and workflow agents connected to internal repositories and APIs?
3. **[C16 — Human-in-the-loop approval gates | Ask Vendor]** Can administrators enforce mandatory human-in-the-loop approval gates in OpenAI before any state-changing, external, or destructive action executes for Autonomous coding and workflow agents connected to internal repositories and APIs?
4. **[C04 — Incident / breach notification SLA | AMBER]** What is OpenAI's binding contractual SLA (in hours) for notifying customers of a confirmed security incident or personal data breach affecting customer data?
5. **[C05 — SSO / MFA & RBAC | AMBER]** Are SAML/OIDC SSO, enforced MFA, SCIM provisioning, and granular RBAC included on our target OpenAI plan without requiring an enterprise-only upgrade?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 18:49 GMT** using polite public HTTP requests.

| Category | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Trust & Security | `ok` | 200 | 3,838 | [openai.com](https://openai.com) | Fetched cleanly. |
| AI Governance | `ok` | 200 | 15,532 | [openai.com/enterprise-privacy](https://openai.com/enterprise-privacy/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 21,359 | [openai.com/policies/data-processing-addendum](https://openai.com/policies/data-processing-addendum/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 29,807 | [openai.com/policies/row-privacy-policy](https://openai.com/policies/row-privacy-policy/) | Fetched cleanly. |
| Subprocessors | `js_shell` | 200 | 0 | [platform.openai.com/subprocessors](https://platform.openai.com/subprocessors) | JS-rendered SPA shell (0 extracted chars, 3 scripts); requires headless browser. |
| Vulnerability & Advisories | `ok` | 200 | 1,272 | [openai.com/.well-known/security.txt](https://openai.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Trust & Security | `ok` | 200 | 6,480 | [trust.openai.com](https://trust.openai.com/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 6,659 | [openai.com/security-and-privacy](https://openai.com/security-and-privacy/) | Fetched cleanly. |
| Resilience & Status | `ok` | 200 | 1,868 | [status.openai.com](https://status.openai.com/) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 6,480 | [trust.openai.com](https://trust.openai.com/?bs2cb=9e7499106794e973&itemName=application_security&itemUid=a5bb6b4d-c23b-4d4f-9da1-bedf5dc74ff5&source=click) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 6,480 | [trust.openai.com](https://trust.openai.com/?bs2cb=9e7499106794e973&itemName=endpoint_security&itemUid=a5bb6b4d-c23b-4d4f-9da1-bedf5dc74ff5&source=click) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 6,480 | [trust.openai.com](https://trust.openai.com/?bs2cb=9e7499106794e973&itemName=certifications&itemUid=a5bb6b4d-c23b-4d4f-9da1-bedf5dc74ff5&source=click) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 6,480 | [trust.openai.com](https://trust.openai.com/?bs2cb=9e7499106794e973&itemName=data_security&itemUid=a5bb6b4d-c23b-4d4f-9da1-bedf5dc74ff5&source=click) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 6,480 | [trust.openai.com](https://trust.openai.com/?bs2cb=9e7499106794e973&itemName=legal&itemUid=a5bb6b4d-c23b-4d4f-9da1-bedf5dc74ff5&source=click) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 6,480 | [trust.openai.com](https://trust.openai.com/?bs2cb=9e7499106794e973&itemName=network_security&itemUid=a5bb6b4d-c23b-4d4f-9da1-bedf5dc74ff5&source=click) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 6,480 | [trust.openai.com](https://trust.openai.com/?bs2cb=9e7499106794e973&itemName=data_privacy&itemUid=a5bb6b4d-c23b-4d4f-9da1-bedf5dc74ff5&source=click) | Fetched cleanly. |
| Privacy & DPA | `error` | 200 | 0 | [cdn.openai.com/osa/openai-sdpa.pdf](https://cdn.openai.com/osa/openai-sdpa.pdf) | Expected PDF but response did not have a valid %PDF header. |
| Certifications & ISO | `ok` | 200 | 4,240 | [openai.com/product-compliance-status](https://openai.com/product-compliance-status/) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 131 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=openai&resultsPerPage=15) | Live NVD lookup complete: 0 product-matched CVE(s) out of 196 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 18:49 GMT · Public vendor evidence only.*
