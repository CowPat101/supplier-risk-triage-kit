# Supplier Risk Triage Brief — Zapier

**Tier:** **Tier 1 (Deep Review)** | **Primary URL:** [https://zapier.com](https://zapier.com) | **Assessed:** 2026-12-28 18:49 GMT

**Use case:** Automated cross-application workflows and AI actions writing to business SaaS tools  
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
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages confirm SOC 2 Type II, ISO/IEC 27001, Penetration Testing. <br>*"`SOC 2 Type II & SOC 3`"* | [zapier.com](https://zapier.com) · [zapier.com/legal/data-privacy](https://zapier.com/legal/data-privacy) · [zapier.com/legal/data-processing-addendum](https://zapier.com/legal/data-processing-addendum) |
| `C02` | **Data residency & cross-border transfers** | **AMBER** | Public pages confirm cross-border transfer mechanisms, but regional data residency options were not fully detailed. <br>*"`Data Privacy Framework (DPF) Program`"* | [zapier.com/legal/data-privacy](https://zapier.com/legal/data-privacy) · [zapier.com/legal/data-processing-addendum](https://zapier.com/legal/data-processing-addendum) · [zapier.com/security-compliance](https://zapier.com/security-compliance) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, UK GDPR, SCCs terms. <br>*"`Zapier regularly reviews and periodically updates its Privacy Policy, Data Processing Addendum, and Terms of Service with respect to compliance with such data privacy laws and regulations.`"* | [zapier.com/legal/data-privacy](https://zapier.com/legal/data-privacy) · [zapier.com/legal/data-processing-addendum](https://zapier.com/legal/data-processing-addendum) · [trust.zapier.com](https://trust.zapier.com/) |
| `C04` | **Incident / breach notification SLA** | **GREEN** | Public terms specify a security/breach notification SLA of 48 hours (within 72h threshold). <br>*"`If Zapier becomes aware of a Security Incident, Zapier will (a) notify you without undue delay, and not later than 48 hours after Zapier discovers the Security Incident, and (b) make reasonable efforts to identify the cause of…`"* | [zapier.com/legal/data-processing-addendum](https://zapier.com/legal/data-processing-addendum) |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA, RBAC/SCIM. <br>*"`SSO + user provisioning`"* | [zapier.com](https://zapier.com) · [zapier.com/security-compliance](https://zapier.com/security-compliance) · [zapier.com/legal/data-processing-addendum](https://zapier.com/legal/data-processing-addendum) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages confirm encryption both in transit and at rest. <br>*"`In-transit: We make HTTPS encryption (also referred to as SSL or TLS) available on all our login interfaces and on every customer site hosted on Zapier products.`"* | [zapier.com/legal/data-processing-addendum](https://zapier.com/legal/data-processing-addendum) · [zapier.com/security-compliance](https://zapier.com/security-compliance) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Public Status Page. <br>*"`Our products are designed to ensure redundancy and seamless failover.`"* | [zapier.com/legal/data-processing-addendum](https://zapier.com/legal/data-processing-addendum) · [trust.zapier.com](https://trust.zapier.com/) · [status.zapier.com](https://status.zapier.com/) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme. <br>*"`# Do not send bug bounty reports here \| Contact: mailto:security@zapier.com \| # Send bug bounty reports here, or join us on HackerOne`"* | [zapier.com/.well-known/security.txt](https://zapier.com/.well-known/security.txt) · [zapier.com/legal/data-processing-addendum](https://zapier.com/legal/data-processing-addendum) · [trust.zapier.com](https://trust.zapier.com/) |
| `C09` | **Public breach / CVE track record** | **AMBER** | Live NVD lookup matched 1 product CVE(s) including CRITICAL (CVE-2022-28802); confirm patch status. <br>*"`CVE-2022-28802 [CRITICAL (CVSS 9.9), 2022-09-21]: Code by Zapier before 2022-08-17 allowed intra-account privilege escalation that included execution of Python or JavaScript code. In other words, Code by Zapier was providing a…`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=zapier&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies document customer data retention and deletion timelines. <br>*"`Deletes customer data on request`"* | [trust.zapier.com](https://trust.zapier.com/) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`In the event that Zapier updates the Subprocessor List, Zapier will provide fourteen (14) days’ advance written notice (which may be via email, a posting, notification on an online portal for our services, or other reasonable…`"* | [zapier.com/legal/data-processing-addendum](https://zapier.com/legal/data-processing-addendum) · [trust.zapier.com](https://trust.zapier.com/) · [zapier.com/legal/standard-contractual-clauses](https://zapier.com/legal/standard-contractual-clauses) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **GREEN** | Public pages explicitly state business/API/customer data is not used to train AI models by default. <br>*"`Our artificial intelligence subprocessors do not use Customer Content to train, fine-tune, or improve their AI models.`"* | [zapier.com/legal/subprocessors](https://zapier.com/legal/subprocessors) |
| `C13` | **Zero-data-retention (ZDR) availability** | **GREEN** | Public documentation confirms Zero-Data-Retention (ZDR) or non-persistence of AI prompts/inputs. <br>*"`Zapier has implemented OpenAI’s Zero Day Retention (ZDR) feature.`"* | [zapier.com/legal/subprocessors](https://zapier.com/legal/subprocessors) |
| `C14` | **Tool/connector read-vs-write permissions** | **Ask Vendor** | No public documentation detailing read-vs-write permission scoping for tools, connectors, or API tokens was found in the fetched pages. | — |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **GREEN** | Public docs describe prompt-injection defences, instruction hierarchy, or sandboxed execution boundaries. <br>*"`AI guardrails: Scan AI steps, agents, and MCP connections for PII, prompt injection, and toxicity.`"* | [zapier.com/security-compliance](https://zapier.com/security-compliance) |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **AMBER** | Audit or activity logging is mentioned, but autonomous/agentic action coverage and SIEM export were not fully detailed. <br>*"`Zapier applies your policies, guardrails, and audit trail across workflows, agents, and AI steps.`"* | [zapier.com/security-compliance](https://zapier.com/security-compliance) |
| `C18` | **Third-party LLM / subprocessor chaining** | **Ask Vendor** | No public disclosure clarifying third-party LLM providers or AI subprocessor chaining was found in the fetched pages. | — |

## Targeted Follow-Up Questions (Prioritised)

1. **[C14 — Tool/connector read-vs-write permissions | Ask Vendor]** Can Zapier's connectors, integrations, and API tokens be restricted to least-privilege read-only scopes, and how are write permissions isolated for Automated cross-application workflows and AI actions writing to business SaaS tools?
2. **[C16 — Human-in-the-loop approval gates | Ask Vendor]** Can administrators enforce mandatory human-in-the-loop approval gates in Zapier before any state-changing, external, or destructive action executes for Automated cross-application workflows and AI actions writing to business SaaS tools?
3. **[C18 — Third-party LLM / subprocessor chaining | Ask Vendor]** Which third-party LLM or AI model providers receive customer data when using Zapier for Automated cross-application workflows and AI actions writing to business SaaS tools, can model routing be pinned, and do downstream providers enforce ZDR and non-training terms?
4. **[C17 — Autonomous action audit logs | AMBER]** Do Zapier's audit logs record every automated/agentic tool invocation (actor, target, payload summary, timestamp), how long are logs retained, and can they stream to our SIEM?
5. **[C02 — Data residency & cross-border transfers | AMBER]** Where will our organisation's data be hosted and processed by Zapier for Automated cross-application workflows and AI actions writing to business SaaS tools, is UK/EU data residency available, and which lawful cross-border transfer mechanism applies?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 18:49 GMT** using polite public HTTP requests.

| Category | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Trust & Security | `ok` | 200 | 24,320 | [zapier.com](https://zapier.com) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 11,116 | [zapier.com/legal/data-privacy](https://zapier.com/legal/data-privacy) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 36,683 | [zapier.com/legal/data-processing-addendum](https://zapier.com/legal/data-processing-addendum) | Fetched cleanly. |
| Subprocessors | `ok` | 200 | 7,468 | [zapier.com/legal/subprocessors](https://zapier.com/legal/subprocessors) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 402 | [zapier.com/.well-known/security.txt](https://zapier.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Trust & Security | `ok` | 200 | 12,158 | [trust.zapier.com](https://trust.zapier.com/) | Fetched cleanly. |
| Resilience & Status | `ok` | 200 | 947 | [status.zapier.com](https://status.zapier.com/) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 11,198 | [zapier.com/security-compliance](https://zapier.com/security-compliance) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 41,707 | [zapier.com/legal/terms-of-service](https://zapier.com/legal/terms-of-service) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 8,492 | [zapier.com/l/bug-bounty-program](https://zapier.com/l/bug-bounty-program) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 3,278 | [zapier.com/l/bug-bounty-program/submission](https://zapier.com/l/bug-bounty-program/submission) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 30,120 | [zapier.com/apps/slack/integrations](https://zapier.com/apps/slack/integrations) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 32,564 | [zapier.com/privacy](https://zapier.com/privacy?cookie-settings=1) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 32,564 | [zapier.com/privacy](https://zapier.com/privacy) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 3,879 | [zapier.com/legal](https://zapier.com/legal) | Fetched cleanly. |
| Certifications & ISO | `ok` | 200 | 3,408 | [help.zapier.com/hc/en-us/articles/8496181993613-…](https://help.zapier.com/hc/en-us/articles/8496181993613-Security-and-compliance-at-Zapier) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 72,123 | [zapier.com/legal/standard-contractual-clauses](https://zapier.com/legal/standard-contractual-clauses) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 400 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=zapier&resultsPerPage=15) | Live NVD lookup complete: 1 product-matched CVE(s) out of 7 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 18:49 GMT · Public vendor evidence only.*
