# Supplier Risk Triage Brief — Cal

**Tier:** **Tier 2 (Targeted Review)** | **Primary URL:** [https://cal.com](https://cal.com) | **Assessed:** 2026-12-28 19:01 GMT (8.6s)

**Use case:** External and internal meeting scheduling with calendar integrations  
**Context flags:** Sensitive data: `Yes` · Autonomous writes: `No` · AI/Agentic scope: `Applicable`  
**Live TLS/HTTPS posture:** TLSv1.3 · Issuer: Google Trust Services / WE1 · Expires: Feb  8 14:43:33 2027 GMT (41d) · HSTS: Yes · HTTP→HTTPS: Yes

> **Tiering rationale:** Assigned Tier 2 (Targeted Review) because the supplier touches internal or sensitive data without autonomous write actions.  
> **Recommended action:** Conduct a focused targeted review and resolve the 3–5 prioritised gap questions with the vendor prior to onboarding.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **14** | **0** | **0** | **4** | **0** | **22 ok** / 0 blocked / 0 JS-shell / 0 PDF (22 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages confirm SOC 2 Type II, ISO/IEC 27001, Penetration Testing. <br>*"`Healthcare practices use it as patient scheduling software and physician scheduling software with HIPAA compliance, SOC 2 Type II certification, and encrypted storage.`"* | [cal.com](https://cal.com) · [cal.com/security](https://cal.com/security) · [trust.cal.com](https://trust.cal.com) |
| `C02` | **Data residency & cross-border transfers** | **GREEN** | Public pages document hosting/data residency and lawful cross-border transfer mechanisms. <br>*"`Encrypted in transit and at rest, continuously monitored, hosted in the US or the EU.`"* | [cal.com](https://cal.com) · [cal.com/security](https://cal.com/security) · [trust.cal.com](https://trust.cal.com) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, GDPR, SCCs terms. <br>*"`Data Processing Agreement (DPA)`"* | [trust.cal.com](https://trust.cal.com) · [trust.cal.com/subprocessors](https://trust.cal.com/subprocessors) · [cal.com/help/privacy-and-compliance/elev…](https://cal.com/help/privacy-and-compliance/elevenlabs) |
| `C04` | **Incident / breach notification SLA** | **Ask Vendor** | No explicit public security incident or personal data breach notification SLA was found in the fetched pages. | — |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA, RBAC/SCIM. <br>*"`SAML SSO and SCIM provisioning`"* | [cal.com](https://cal.com) · [cal.com/security](https://cal.com/security) · [trust.cal.com](https://trust.cal.com) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages (and live TLS check where run) confirm encryption both in transit and at rest. <br>*"`Encrypted in transit and at rest, continuously monitored, hosted in the US or the EU.`"* | [cal.com](https://cal.com) · [trust.cal.com](https://trust.cal.com) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Uptime SLA, Public Status Page. <br>*"`Business Continuity & DR10 controls`"* | [trust.cal.com](https://trust.cal.com) · [cal.com](https://cal.com) · [status.cal.com](https://status.cal.com) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme. <br>*"`Contact: https://github.com/calcom/cal.com/security/advisories \| Expires: 2030-06-01T00:00:00.000Z \| Canonical: https://cal.com/.well-known/security.txt \| Policy: https://cal.com/security`"* | [cal.com/.well-known/security.txt](https://cal.com/.well-known/security.txt) · [cal.com/security](https://cal.com/security) |
| `C09` | **Public breach / CVE track record** | **GREEN** | Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor). <br>*"`Live NVD CVE API v2.0 lookup for 'Cal' (domain: cal.com): 28468 raw keyword hits returned; 0 product-matched CVE(s) identified.`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Cal&resultsPerPage=15) · [trust.cal.com](https://trust.cal.com) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies document customer data retention and deletion timelines. <br>*"`Customer Data Deletion Upon Termination`"* | [trust.cal.com](https://trust.cal.com) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`Cal.com has data processing agreements (DPAs) in place with sub-processors that include the minimum technical and organizational measures that the third parties need to implement to meet the objectives of Cal.com's privacy…`"* | [trust.cal.com](https://trust.cal.com) · [cal.com/help/privacy-and-compliance/elev…](https://cal.com/help/privacy-and-compliance/elevenlabs) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **GREEN** | Public pages explicitly state business/API/customer data is not used to train AI models by default. <br>*"`Zero Data Retention agreed with OpenAI; no model training on customer data.`"* | [trust.cal.com/subprocessors](https://trust.cal.com/subprocessors) |
| `C13` | **Zero-data-retention (ZDR) availability** | **GREEN** | Public documentation confirms Zero-Data-Retention (ZDR) or non-persistence of AI prompts/inputs. <br>*"`Zero Data Retention agreed with OpenAI; no model training on customer data.`"* | [trust.cal.com/subprocessors](https://trust.cal.com/subprocessors) |
| `C14` | **Tool/connector read-vs-write permissions** | **Ask Vendor** | No public documentation detailing read-vs-write permission scoping for tools, connectors, or API tokens was found in the fetched pages. | — |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **Ask Vendor** | No public technical documentation on prompt-injection mitigations or untrusted-data isolation boundaries was found in the fetched pages. | — |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **GREEN** | Public security docs confirm exportable or SIEM-integrated audit logging for user/API actions. <br>*"`Cal.com has configured audit logs to contain user or identity, type of event, date and time, success and failure indication, origination of event, affected data, and system component, resource, or service.`"* | [trust.cal.com](https://trust.cal.com) |
| `C18` | **Third-party LLM / subprocessor chaining** | **GREEN** | Public docs explicitly disclose downstream AI/LLM model providers or confirm first-party model hosting. <br>*"`Zero Data Retention agreed with OpenAI; no model training on customer data.`"* | [trust.cal.com/subprocessors](https://trust.cal.com/subprocessors) |

## Targeted Follow-Up Questions (Prioritised)

1. **[C04 — Incident / breach notification SLA | Ask Vendor]** What is Cal's binding contractual SLA (in hours) for notifying customers of a confirmed security incident or personal data breach affecting customer data?
2. **[C15 — Untrusted-data & prompt-injection boundaries | Ask Vendor]** What architectural controls does Cal enforce to prevent indirect prompt injection and isolate untrusted external content from privileged actions in External and internal meeting scheduling with calendar integrations?
3. **[C14 — Tool/connector read-vs-write permissions | Ask Vendor]** Can Cal's connectors, integrations, and API tokens be restricted to least-privilege read-only scopes, and how are write permissions isolated for External and internal meeting scheduling with calendar integrations?
4. **[C16 — Human-in-the-loop approval gates | Ask Vendor]** Can administrators enforce mandatory human-in-the-loop approval gates in Cal before any state-changing, external, or destructive action executes for External and internal meeting scheduling with calendar integrations?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 19:01 GMT** using polite public HTTP requests.

| Category | Platform | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| Vulnerability & Advisories | — | `ok` | 200 | 181 | [cal.com/.well-known/security.txt](https://cal.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Trust & Security | — | `ok` | 200 | 21,574 | [cal.com](https://cal.com) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 327 | [status.cal.com](https://status.cal.com) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 11,997 | [cal.com/security](https://cal.com/security) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 91,516 | [trust.cal.com](https://trust.cal.com) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 9,634 | [cal.com/docs/api-reference/v2/introduction](https://cal.com/docs/api-reference/v2/introduction) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 12,446 | [cal.com/docs/features/cal-ai-connect-now](https://cal.com/docs/features/cal-ai-connect-now) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 4,209 | [cal.com/docs/features/team-availability-…](https://cal.com/docs/features/team-availability-booking) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 5,748 | [cal.com/docs/features/isolated-availability](https://cal.com/docs/features/isolated-availability) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 4,973 | [cal.com/docs/features/organization-ai-op…](https://cal.com/docs/features/organization-ai-opt-out) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 9,531 | [cal.com/docs/features/workflow-email-images](https://cal.com/docs/features/workflow-email-images) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 3,820 | [cal.com/docs/features/organization-email…](https://cal.com/docs/features/organization-email-branding) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 6,984 | [cal.com/docs/features/cal-events-slack-a…](https://cal.com/docs/features/cal-events-slack-announcements) | Fetched cleanly. |
| Subprocessors | — | `ok` | 200 | 8,091 | [trust.cal.com/subprocessors](https://trust.cal.com/subprocessors) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 8,135 | [cal.com/docs/features/cal-events-waitlist](https://cal.com/docs/features/cal-events-waitlist) | Fetched cleanly. |
| Certifications & ISO | — | `ok` | 200 | 1,740 | [cal.com/help/privacy-and-compliance/goog…](https://cal.com/help/privacy-and-compliance/google-calendar-privacy) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 7,956 | [cal.com/docs/features/verified-secondary…](https://cal.com/docs/features/verified-secondary-domains) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 7,214 | [cal.com/docs/features/out-of-office-slac…](https://cal.com/docs/features/out-of-office-slack-announcements) | Fetched cleanly. |
| Certifications & ISO | — | `ok` | 200 | 8,992 | [cal.com/help/privacy-and-compliance/elev…](https://cal.com/help/privacy-and-compliance/elevenlabs) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 2,112 | [cal.com/help/welcome](https://cal.com/help/welcome) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 227 | [cal.com](https://cal.com) | Live TLS probe: TLSv1.3, HSTS=Yes. |
| Vulnerability & Advisories | — | `ok` | 200 | 127 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Cal&resultsPerPage=15) | Live NVD lookup complete: 0 product-matched CVE(s) out of 28468 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 19:01 GMT · Public vendor evidence only.*
