# Supplier Risk Triage Brief — Cursor

**Tier:** **Tier 1 (Deep Review)** | **Primary URL:** [https://cursor.com](https://cursor.com) | **Assessed:** 2026-12-28 18:49 GMT

**Use case:** AI-native code editor with autonomous multi-file edits and terminal commands  
**Context flags:** Sensitive data: `Yes` · Autonomous writes: `Yes` · AI/Agentic scope: `Applicable`

> **Tiering rationale:** Assigned Tier 1 (Deep Review) because the intended use case involves autonomous write actions alongside sensitive or internal data.  
> **Recommended action:** Flag for full security architecture, contractual DPA/AI addendum, and assume-breach review prior to production enablement.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **9** | **4** | **0** | **5** | **0** | **16 ok** / 0 blocked / 0 JS-shell (16 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages confirm SOC 2 Type II, ISO/IEC 27001, ISO/IEC 42001, Penetration Testing. <br>*"`Cursor holds AIUC-1, ISO/IEC 27001:2022, and ISO/IEC 42001:2023 certifications, along with a SOC 2 Type II attestation.`"* | [cursor.com/security](https://cursor.com/security) · [cursor.com/en-US/security](https://cursor.com/en-US/security) · [docs.grok.com/build/agents-window/help/securit…](https://docs.grok.com/build/agents-window/help/security-and-privacy/privacy) |
| `C02` | **Data residency & cross-border transfers** | **Ask Vendor** | No public documentation clarifying hosting regions, data residency options, or cross-border transfer safeguards was found in the fetched pages. | — |
| `C03` | **DPA / GDPR / UK GDPR terms** | **AMBER** | Public pages reference a DPA, but complete DPA + UK GDPR/SCC terms were not confirmed. <br>*"`These Grok Bot Terms (“Grok Bot Terms”) supplement the agreement governing Customer’s use of the Services, which include the product identified as Grok Bot (“Grok Bot”), including any applicable Order Forms, data processing…`"* | [cursor.com/terms/grok-bot](https://cursor.com/terms/grok-bot) · [cursor.com/en-US/legal](https://cursor.com/en-US/legal) · [docs.grok.com/build/agents-window/enterprise/s…](https://docs.grok.com/build/agents-window/enterprise/security-hardening) |
| `C04` | **Incident / breach notification SLA** | **Ask Vendor** | No explicit public security incident or personal data breach notification SLA was found in the fetched pages. | — |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA. <br>*"`Lock identity with SSO, SCIM, and Allowed Team IDs (MDM); restrict extensions, set an install cooldown (and optional signature verification), and keep clients on a supported version.`"* | [docs.grok.com/build/agents-window/enterprise/s…](https://docs.grok.com/build/agents-window/enterprise/security-hardening) · [cursor.com/security](https://cursor.com/security) · [cursor.com/en-US/security](https://cursor.com/en-US/security) |
| `C06` | **Encryption in transit / at rest** | **AMBER** | Public pages confirm encryption at rest, but the complementary layer was not explicitly stated. <br>*"`Data Encryption and CMEK`"* | [cursor.com/security](https://cursor.com/security) · [cursor.com/en-US/security](https://cursor.com/en-US/security) · [docs.grok.com/build/agents-window/enterprise/s…](https://docs.grok.com/build/agents-window/enterprise/security-hardening) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **AMBER** | Partial resilience evidence found (live public status page); full BCP/DR testing and RTO/RPO targets not confirmed. <br>*"`Live public status page fetched (SpaceXSI Status): Current status of SpaceXSI products and APIs. OverviewHistory Toggle theme Time Try Grok on WebiOSAndroidGrok on X Products Grok𝕏Grok EnterpriseGrokipedia API OverviewVoice…`"* | [status.x.ai](https://status.x.ai/) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme. <br>*"`Contact: https://hackerone.com/spacexsi \| Expires: 2027-12-15T00:00:00.000Z \| Preferred-Languages: en \| Canonical: https://cursor.com/.well-known/security.txt`"* | [cursor.com/.well-known/security.txt](https://cursor.com/.well-known/security.txt) · [cursor.com/security](https://cursor.com/security) · [cursor.com/en-US/security](https://cursor.com/en-US/security) |
| `C09` | **Public breach / CVE track record** | **GREEN** | Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor). <br>*"`Live NVD CVE API v2.0 lookup for 'cursor' (domain: cursor.com): 309 raw keyword hits returned; 0 product-matched CVE(s) identified.`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=cursor&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies specify customer data retention periods and deletion/erasure timelines. <br>*"`Grok Bot may retain Customer Data, files, browser sessions, credentials, memory, and routines in a persistent cloud environment.`"* | [cursor.com/terms/grok-bot](https://cursor.com/terms/grok-bot) · [cursor.com/terms-of-service](https://cursor.com/terms-of-service) · [cursor.com/security](https://cursor.com/security) |
| `C11` | **Subprocessor transparency & change notice** | **AMBER** | Public pages evidence a public subprocessor list, but advance change-notice/objection timelines were not confirmed. <br>*"`Our list of subprocessors is published on our trust portal.`"* | [cursor.com/security](https://cursor.com/security) · [cursor.com/en-US/security](https://cursor.com/en-US/security) · [docs.grok.com/build/agents-window/help/securit…](https://docs.grok.com/build/agents-window/help/security-and-privacy/privacy) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **GREEN** | Public pages explicitly state business/API/customer data is not used to train AI models by default. <br>*"`ANYSPHERE WILL NOT USE CONTENT TO TRAIN, OR ALLOW ANY THIRD PARTY TO TRAIN, ANY AI MODELS, UNLESS YOU’VE EXPLICITLY AGREED TO THE USE OF CONTENT FOR TRAINING.`"* | [cursor.com/terms-of-service](https://cursor.com/terms-of-service) · [cursor.com/privacy](https://cursor.com/privacy) · [cursor.com/en-US/privacy](https://cursor.com/en-US/privacy) |
| `C13` | **Zero-data-retention (ZDR) availability** | **GREEN** | Public documentation confirms Zero-Data-Retention (ZDR) or non-persistence of AI prompts/inputs. <br>*"`Enforce Privacy Mode org-wide so members can't disable Privacy Mode or its zero data retention commitments for Grok Build-routed models.`"* | [docs.grok.com/build/agents-window/enterprise/s…](https://docs.grok.com/build/agents-window/enterprise/security-hardening) · [docs.grok.com/build/agents-window/help/securit…](https://docs.grok.com/build/agents-window/help/security-and-privacy/privacy) |
| `C14` | **Tool/connector read-vs-write permissions** | **Ask Vendor** | No public documentation detailing read-vs-write permission scoping for tools, connectors, or API tokens was found in the fetched pages. | — |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **Ask Vendor** | No public technical documentation on prompt-injection mitigations or untrusted-data isolation boundaries was found in the fetched pages. | — |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **GREEN** | Public security docs confirm exportable or SIEM-integrated audit logging for user/API actions. <br>*"`Periodically review and stream audit logs to your SIEM.`"* | [docs.grok.com/build/agents-window/enterprise/s…](https://docs.grok.com/build/agents-window/enterprise/security-hardening) |
| `C18` | **Third-party LLM / subprocessor chaining** | **GREEN** | Public docs explicitly disclose downstream AI/LLM model providers or confirm first-party model hosting. <br>*"`When you use AI features, Grok Build sends prompts and code context to model providers like Anthropic and Google.`"* | [docs.grok.com/build/agents-window/help/securit…](https://docs.grok.com/build/agents-window/help/security-and-privacy/privacy) |

## Targeted Follow-Up Questions (Prioritised)

1. **[C15 — Untrusted-data & prompt-injection boundaries | Ask Vendor]** What architectural controls does Cursor enforce to prevent indirect prompt injection and isolate untrusted external content from privileged actions in AI-native code editor with autonomous multi-file edits and terminal commands?
2. **[C04 — Incident / breach notification SLA | Ask Vendor]** What is Cursor's binding contractual SLA (in hours) for notifying customers of a confirmed security incident or personal data breach affecting customer data?
3. **[C14 — Tool/connector read-vs-write permissions | Ask Vendor]** Can Cursor's connectors, integrations, and API tokens be restricted to least-privilege read-only scopes, and how are write permissions isolated for AI-native code editor with autonomous multi-file edits and terminal commands?
4. **[C16 — Human-in-the-loop approval gates | Ask Vendor]** Can administrators enforce mandatory human-in-the-loop approval gates in Cursor before any state-changing, external, or destructive action executes for AI-native code editor with autonomous multi-file edits and terminal commands?
5. **[C02 — Data residency & cross-border transfers | Ask Vendor]** Where will our organisation's data be hosted and processed by Cursor for AI-native code editor with autonomous multi-file edits and terminal commands, is UK/EU data residency available, and which lawful cross-border transfer mechanism applies?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 18:49 GMT** using polite public HTTP requests.

| Category | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Privacy & DPA | `ok` | 200 | 31,615 | [cursor.com/terms-of-service](https://cursor.com/terms-of-service) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 17,875 | [cursor.com/privacy](https://cursor.com/privacy) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 4,243 | [cursor.com/security](https://cursor.com/security) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 304 | [trust.cursor.com](https://trust.cursor.com/) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 4,378 | [cursor.com](https://cursor.com) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 191 | [cursor.com/.well-known/security.txt](https://cursor.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Resilience & Status | `ok` | 200 | 308 | [status.x.ai](https://status.x.ai/) | Fetched cleanly. |
| Subprocessors | `ok` | 200 | 304 | [trust.cursor.com/subprocessors](https://trust.cursor.com/subprocessors) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 4,243 | [cursor.com/en-US/security](https://cursor.com/en-US/security) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 11,787 | [cursor.com/terms/grok-bot](https://cursor.com/terms/grok-bot) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 1,076 | [cursor.com/en-US/legal](https://cursor.com/en-US/legal) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 19,455 | [docs.grok.com/build/agents-window/enterprise/s…](https://docs.grok.com/build/agents-window/enterprise/security-hardening) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 17,875 | [cursor.com/en-US/privacy](https://cursor.com/en-US/privacy) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 3,410 | [docs.grok.com/build/agents-window/agent/security](https://docs.grok.com/build/agents-window/agent/security) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 5,559 | [docs.grok.com/build/agents-window/help/securit…](https://docs.grok.com/build/agents-window/help/security-and-privacy/privacy) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 131 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=cursor&resultsPerPage=15) | Live NVD lookup complete: 0 product-matched CVE(s) out of 309 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 18:49 GMT · Public vendor evidence only.*
