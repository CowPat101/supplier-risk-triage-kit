# Supplier Risk Triage Brief — Notion

**Tier:** **Tier 2 (Targeted Review)** | **Primary URL:** [https://www.notion.com](https://www.notion.com) | **Assessed:** 2026-12-28 18:49 GMT

**Use case:** Internal knowledge base and AI-assisted document summarisation  
**Context flags:** Sensitive data: `Yes` · Autonomous writes: `No` · AI/Agentic scope: `Applicable`

> **Tiering rationale:** Assigned Tier 2 (Targeted Review) because the supplier touches internal or sensitive data without autonomous write actions.  
> **Recommended action:** Conduct a focused targeted review and resolve the 3–5 prioritised gap questions with the vendor prior to onboarding.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **14** | **2** | **0** | **2** | **0** | **15 ok** / 0 blocked / 1 JS-shell (17 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages confirm SOC 2 Type II, ISO/IEC 27001, ISO/IEC 27701, Penetration Testing. <br>*"`Independently certified: Notion AI is in scope for our SOC 2 Type 2 report and ISO 27001 certification and we require equivalent standards from our third-party providers.`"* | [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices) · [trust.notion.com](https://trust.notion.com/) · [trust.notion.com/security-advisories](https://trust.notion.com/security-advisories) |
| `C02` | **Data residency & cross-border transfers** | **AMBER** | Public pages confirm hosting/data residency, but lawful transfer safeguards were not fully detailed. <br>*"`Data residency for Notion`"* | [notion.com/security](https://www.notion.com/security) · [trust.notion.com](https://trust.notion.com/) · [notion.com/help/category/security-and-privacy](https://www.notion.com/help/category/security-and-privacy) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, GDPR terms. <br>*"`For more detailed information about the technical and organizational measures Notion maintains to protect customer data, review our Security Exhibit and the Technical and Organisational Security Measures in our Data Processing…`"* | [notion.com/security](https://www.notion.com/security) · [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices) · [trust.notion.com](https://trust.notion.com/) |
| `C04` | **Incident / breach notification SLA** | **Ask Vendor** | No explicit public security incident or personal data breach notification SLA was found in the fetched pages. | — |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA, RBAC/SCIM. <br>*"`Sign in with SSO, add MFA, and enforce role‑based and least‑privilege permissions.`"* | [notion.com/security](https://www.notion.com/security) · [trust.notion.com/notion-security-trust](https://trust.notion.com/notion-security-trust) · [trust.notion.com/product-security-features](https://trust.notion.com/product-security-features) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages confirm encryption both in transit and at rest. <br>*"`Encryption in transit and at rest.`"* | [trust.notion.com/notion-security-trust](https://trust.notion.com/notion-security-trust) · [notion.com/security](https://www.notion.com/security) · [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Uptime SLA, Public Status Page. <br>*"`Notion’s infrastructure is built on highly available cloud services with multi-region failover capabilities to minimize downtime and provide seamless service continuity in case of localized failures.`"* | [notion.com/security](https://www.notion.com/security) · [trust.notion.com/notion-security-trust](https://trust.notion.com/notion-security-trust) · [trust.notion.com](https://trust.notion.com/) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Public disclosure channel verified (VDP / Bug Bounty). <br>*"`Notion also maintains a bug bounty program.`"* | [notion.com/security](https://www.notion.com/security) · [trust.notion.com](https://trust.notion.com/) · [trust.notion.com/security-advisories](https://trust.notion.com/security-advisories) |
| `C09` | **Public breach / CVE track record** | **AMBER** | Live NVD lookup matched 1 product CVE(s) (CVE-2024-23743); verify remediation and affected versions. <br>*"`CVE-2024-23743 [LOW (CVSS 3.3), 2024-01-28]: Notion through 3.1.0 on macOS might allow code execution because of RunAsNode and enableNodeClilnspectArguments. NOTE: the vendor states "the attacker must launch the Notion Desktop…`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=notion&resultsPerPage=15) · [notion-status.com](https://www.notion-status.com/) · [notion.com/security/advisories](https://www.notion.com/security/advisories) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies document customer data retention and deletion timelines. <br>*"`Free, Plus, and Business: AI provider retains your data for 30 days or fewer, then deletes it.`"* | [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices) · [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices?_ck=3217d825eed0c6bf7a330a82f0fc3f3ba1f333cf0f8b2bc6a6ec42a28fc51af3) · [trust.notion.com/product-security-features](https://trust.notion.com/product-security-features) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`How do I subscribe to new Subprocessor notifications?`"* | [trust.notion.com/subprocessors](https://trust.notion.com/subprocessors) · [notion.com/security](https://www.notion.com/security) · [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **GREEN** | Public pages explicitly state business/API/customer data is not used to train AI models by default. <br>*"`Customer data is never used to train AI models by Notion or its subprocessors.`"* | [notion.com/security](https://www.notion.com/security) · [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices) · [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices?_ck=3217d825eed0c6bf7a330a82f0fc3f3ba1f333cf0f8b2bc6a6ec42a28fc51af3) |
| `C13` | **Zero-data-retention (ZDR) availability** | **GREEN** | Public documentation confirms Zero-Data-Retention (ZDR) or non-persistence of AI prompts/inputs. <br>*"`Enterprise customers - Varies by model: Most models we use offer zero data retention (ZDR), meaning they process your data only to generate a response and keep nothing afterward.`"* | [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices) · [trust.notion.com/notion-security-trust](https://trust.notion.com/notion-security-trust) · [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices?_ck=3217d825eed0c6bf7a330a82f0fc3f3ba1f333cf0f8b2bc6a6ec42a28fc51af3) |
| `C14` | **Tool/connector read-vs-write permissions** | **GREEN** | Public docs confirm granular or read-vs-write permission scoping for tools, tokens, or connectors. <br>*"`Least privilege access based on role, business need, and need-to-know coupled with time-bound access, reviewed frequently.`"* | [notion.com/security](https://www.notion.com/security) |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **GREEN** | Public docs describe prompt-injection defences, instruction hierarchy, or sandboxed execution boundaries. <br>*"`Features include prompt-injection guardrails, least-privilege permission enforcement, human-in-the-loop confirmation, hidden-command detection, and OWASP LLM Top 10-aligned adversarial testing.`"* | [notion.com/security](https://www.notion.com/security) · [trust.notion.com](https://trust.notion.com/) |
| `C16` | **Human-in-the-loop approval gates** | **GREEN** | Public docs confirm human-in-the-loop approval or user confirmation gates before executing actions. <br>*"`Features include prompt-injection guardrails, least-privilege permission enforcement, human-in-the-loop confirmation, hidden-command detection, and OWASP LLM Top 10-aligned adversarial testing.`"* | [notion.com/security](https://www.notion.com/security) |
| `C17` | **Autonomous action audit logs** | **GREEN** | Public security docs confirm exportable or SIEM-integrated audit logging for user/API actions. <br>*"`Custom Agent activity can be exported to supported SIEM platforms through audit logs.`"* | [trust.notion.com/notion-security-trust](https://trust.notion.com/notion-security-trust) · [trust.notion.com/product-security-features](https://trust.notion.com/product-security-features) |
| `C18` | **Third-party LLM / subprocessor chaining** | **Ask Vendor** | No public disclosure clarifying third-party LLM providers or AI subprocessor chaining was found in the fetched pages. | — |

## Targeted Follow-Up Questions (Prioritised)

1. **[C04 — Incident / breach notification SLA | Ask Vendor]** What is Notion's binding contractual SLA (in hours) for notifying customers of a confirmed security incident or personal data breach affecting customer data?
2. **[C18 — Third-party LLM / subprocessor chaining | Ask Vendor]** Which third-party LLM or AI model providers receive customer data when using Notion for Internal knowledge base and AI-assisted document summarisation, can model routing be pinned, and do downstream providers enforce ZDR and non-training terms?
3. **[C02 — Data residency & cross-border transfers | AMBER]** Where will our organisation's data be hosted and processed by Notion for Internal knowledge base and AI-assisted document summarisation, is UK/EU data residency available, and which lawful cross-border transfer mechanism applies?
4. **[C09 — Public breach / CVE track record | AMBER]** Has Notion experienced any material security incidents, data breaches, or critical CVEs affecting customer data in the past 24 months, and what root-cause remediation was completed?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 18:49 GMT** using polite public HTTP requests.

| Category | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Trust & Security | `ok` | 200 | 3,556 | [notion.com](https://www.notion.com) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 8,286 | [notion.com/security](https://www.notion.com/security) | Fetched cleanly. |
| AI Governance | `ok` | 200 | 9,629 | [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices) | Fetched cleanly. |
| Vulnerability & Advisories | `http_error` | 404 | 0 | [notion.com/.well-known/security.txt](https://www.notion.com/.well-known/security.txt) | HTTP 404 (Not Found). |
| Trust & Security | `js_shell` | 200 | 0 | [notion.notion.site/Security-Exhibit-306efdeead0580b…](https://notion.notion.site/Security-Exhibit-306efdeead0580b1b316ff746169a11f) | JS-rendered SPA shell (113 extracted chars, 39 scripts); requires headless browser. |
| Trust & Security | `ok` | 200 | 5,723 | [trust.notion.com](https://trust.notion.com/) | Fetched cleanly. |
| Resilience & Status | `ok` | 200 | 954 | [notion-status.com](https://www.notion-status.com/) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 1,765 | [notion.com/security/advisories](https://www.notion.com/security/advisories) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 2,917 | [trust.notion.com/security-advisories](https://trust.notion.com/security-advisories) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 3,398 | [trust.notion.com/terms-and-privacy](https://trust.notion.com/terms-and-privacy) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 5,326 | [trust.notion.com/bug-bounty](https://trust.notion.com/bug-bounty) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 11,097 | [trust.notion.com/notion-security-trust](https://trust.notion.com/notion-security-trust) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 2,442 | [notion.com/help/category/security-and-privacy](https://www.notion.com/help/category/security-and-privacy) | Fetched cleanly. |
| AI Governance | `ok` | 200 | 9,629 | [notion.com/help/notion-ai-security-practices](https://www.notion.com/help/notion-ai-security-practices?_ck=3217d825eed0c6bf7a330a82f0fc3f3ba1f333cf0f8b2bc6a6ec42a28fc51af3) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 6,424 | [trust.notion.com/product-security-features](https://trust.notion.com/product-security-features) | Fetched cleanly. |
| Subprocessors | `ok` | 200 | 6,578 | [trust.notion.com/subprocessors](https://trust.notion.com/subprocessors) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 396 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=notion&resultsPerPage=15) | Live NVD lookup complete: 1 product-matched CVE(s) out of 15 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 18:49 GMT · Public vendor evidence only.*
