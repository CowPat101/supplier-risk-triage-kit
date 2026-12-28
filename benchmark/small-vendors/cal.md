# Supplier Risk Triage Brief — Cal

**Tier:** **Tier 2 (Targeted Review)** | **Primary URL:** [https://cal.com](https://cal.com) | **Assessed:** 2026-12-28 19:42 GMT (17.4s)

**Use case:** External and internal meeting scheduling with calendar integrations  
**Context flags:** Sensitive data: `Yes` · Autonomous writes: `No` · AI/Agentic scope: `Applicable`  
**Live TLS/HTTPS posture:** TLSv1.3 · Issuer: Google Trust Services / WE1 · Expires: Feb  8 14:43:33 2027 GMT (41d) · HSTS: Yes · HTTP→HTTPS: Yes
**Detected Trust / Status Platforms:** **Vanta Trust Centre** ([app.vanta.com/browser-use.com/trust/663ixwje3d…](https://app.vanta.com/browser-use.com/trust/663ixwje3dj0nrvd17sfs/subprocessors), `js_shell`)

> **Tiering rationale:** Assigned Tier 2 (Targeted Review) because the supplier touches internal or sensitive data without autonomous write actions.  
> **Recommended action:** Conduct a focused targeted review and resolve the 3–5 prioritised gap questions with the vendor prior to onboarding.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **14** | **0** | **0** | **4** | **0** | **25 ok** / 0 blocked / 1 JS-shell / 1 PDF (26 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **GREEN** | Public pages and formal assurance evidence confirm SOC 2 Type II, ISO/IEC 27001, Penetration Testing. <br>*"`INFORMATION SECURITY MANAGEMENT SYSTEM – ISO/IEC 27001:2022`"* | [trust.dc2ec7dfd5b2346f3b8e598357beb514.r2.cloudflarestorage.com/documents/934f2e84-cad5-4c0d-b87…](https://trust.dc2ec7dfd5b2346f3b8e598357beb514.r2.cloudflarestorage.com/documents/934f2e84-cad5-4c0d-b87d-0257497d47a2/09760cf3-47e8-4fbb-91cd-26116e67b030/Cal.com-Inc._-ISO_IEC-27001-Official-Certificate.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Content-Sha256=UNSIGNED-PAYLOAD&X-Amz-Credential=ea6f682031df695fa5ee8fdddfa557c3%2F20261228%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20261228T194239Z&X-Amz-Expires=60&X-Amz-Signature=ac521cba825de0b7960907ba5efa86e66be4b9ae3dde141393247bda60c8df5d&X-Amz-SignedHeaders=host&response-cache-control=private%2C%20no-store&response-content-disposition=attachment%3B%20filename%3D%22Cal.com-Inc._-ISO_IEC-27001-Official-Certificate.pdf%22%3B%20filename%2A%3DUTF-8%27%27Cal.com%252C%2520Inc._%2520-%2520ISO_IEC%252027001%2520Official%2520Certificate.pdf&response-content-type=application%2Fpdf&x-amz-checksum-mode=ENABLED&x-id=GetObject) · [cal.com/security](https://cal.com/security) · [cal.com/iso27001](https://cal.com/iso27001) |
| `C02` | **Data residency & cross-border transfers** | **GREEN** | Public pages document hosting/data residency and lawful cross-border transfer mechanisms. <br>*"`Data Privacy Framework`"* | [cal.com/security](https://cal.com/security) · [trust.cal.com](https://trust.cal.com) · [cal.com](https://cal.com) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, GDPR, SCCs terms. <br>*"`Approving in the product covers accounts on Cal.com’s standard online DPA.`"* | [cal.com/help/privacy-and-compliance/elev…](https://cal.com/help/privacy-and-compliance/elevenlabs) · [trust.cal.com](https://trust.cal.com) · [cal.com/help/security/security-settings](https://cal.com/help/security/security-settings) |
| `C04` | **Incident / breach notification SLA** | **Ask Vendor** | No explicit public security incident or personal data breach notification SLA was found in the fetched pages. | — |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA, RBAC/SCIM. <br>*"`Multi-factor authentication`"* | [cal.com/security](https://cal.com/security) · [trust.cal.com](https://trust.cal.com) · [cal.com/help/security/account-lockout](https://cal.com/help/security/account-lockout) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages (and live TLS check where run) confirm encryption both in transit and at rest. <br>*"`Encryption in Transit`"* | [trust.cal.com](https://trust.cal.com) · [cal.com](https://cal.com) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Uptime SLA, Public Status Page. <br>*"`Business Continuity & DR10 controls`"* | [trust.cal.com](https://trust.cal.com) · [status.cal.com](https://status.cal.com) · [cal.com](https://cal.com) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme. <br>*"`You can report vulnerabilities here: https://bugcrowd.com/4f0b96d4-2749-415e-b2d8-6aebde98f211/external/report`"* | [cal.com/security](https://cal.com/security) · [cal.com/.well-known/security.txt](https://cal.com/.well-known/security.txt) |
| `C09` | **Public breach / CVE track record** | **GREEN** | Live NVD CVE API lookup verified zero product-matched CVEs (confirm any non-CVE SaaS incidents with vendor). <br>*"`Live NVD CVE API v2.0 lookup for 'Cal' (domain: cal.com): 28470 raw keyword hits returned; 0 product-matched CVE(s) identified.`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Cal&resultsPerPage=15) · [trust.cal.com](https://trust.cal.com) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies specify customer data retention periods and deletion/erasure timelines. <br>*"`Customer Data Deletion Upon Termination`"* | [trust.cal.com](https://trust.cal.com) · [cal.com/help/llms.txt](https://cal.com/help/llms.txt) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`See Cal.com’s subprocessor list.`"* | [cal.com/help/privacy-and-compliance/elev…](https://cal.com/help/privacy-and-compliance/elevenlabs) · [trust.cal.com](https://trust.cal.com) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **GREEN** | Public pages explicitly state business/API/customer data is not used to train AI models by default. <br>*"`Zero Data Retention agreed with OpenAI; no model training on customer data.`"* | [trust.cal.com/subprocessors](https://trust.cal.com/subprocessors) |
| `C13` | **Zero-data-retention (ZDR) availability** | **GREEN** | Public documentation confirms Zero-Data-Retention (ZDR) or non-persistence of AI prompts/inputs. <br>*"`Zero Data Retention agreed with OpenAI; no model training on customer data.`"* | [trust.cal.com/subprocessors](https://trust.cal.com/subprocessors) |
| `C14` | **Tool/connector read-vs-write permissions** | **Ask Vendor** | No public documentation detailing read-vs-write permission scoping for tools, connectors, or API tokens was found in the fetched pages. | — |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **Ask Vendor** | No public technical documentation on prompt-injection mitigations or untrusted-data isolation boundaries was found in the fetched pages. | — |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **GREEN** | Public security docs confirm exportable or SIEM-integrated audit logging for user/API actions. <br>*"`Cal.com has configured audit logs to contain user or identity, type of event, date and time, success and failure indication, origination of event, affected data, and system component, resource, or service.`"* | [trust.cal.com](https://trust.cal.com) · [cal.com/help/llms.txt](https://cal.com/help/llms.txt) |
| `C18` | **Third-party LLM / subprocessor chaining** | **GREEN** | Public docs explicitly disclose downstream AI/LLM model providers or confirm first-party model hosting. <br>*"`Zero Data Retention agreed with OpenAI; no model training on customer data.`"* | [trust.cal.com/subprocessors](https://trust.cal.com/subprocessors) |

## Targeted Follow-Up Questions (Prioritised)

1. **[C04 — Incident / breach notification SLA | Ask Vendor]** What is Cal's binding contractual SLA (in hours) for notifying customers of a confirmed security incident or personal data breach affecting customer data?
2. **[C15 — Untrusted-data & prompt-injection boundaries | Ask Vendor]** What architectural controls does Cal enforce to prevent indirect prompt injection and isolate untrusted external content from privileged actions in External and internal meeting scheduling with calendar integrations?
3. **[C14 — Tool/connector read-vs-write permissions | Ask Vendor]** Can Cal's connectors, integrations, and API tokens be restricted to least-privilege read-only scopes, and how are write permissions isolated for External and internal meeting scheduling with calendar integrations?
4. **[C16 — Human-in-the-loop approval gates | Ask Vendor]** Can administrators enforce mandatory human-in-the-loop approval gates in Cal before any state-changing, external, or destructive action executes for External and internal meeting scheduling with calendar integrations?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 19:42 GMT** using polite public HTTP requests.

| Category | Platform | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| Vulnerability & Advisories | — | `ok` | 200 | 181 | [cal.com/.well-known/security.txt](https://cal.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| Trust & Security | — | `ok` | 200 | 21,574 | [cal.com](https://cal.com) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 327 | [status.cal.com](https://status.cal.com) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 11,997 | [cal.com/security](https://cal.com/security) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 91,516 | [trust.cal.com](https://trust.cal.com) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 9,634 | [cal.com/docs/api-reference/v2/introduction](https://cal.com/docs/api-reference/v2/introduction) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 3,139 | [cal.com/help/security/account-lockout](https://cal.com/help/security/account-lockout) | Fetched cleanly. |
| Certifications & ISO | — | `ok` | 200 | 3,231 | [cal.com/help/security/security-settings](https://cal.com/help/security/security-settings) | Fetched cleanly. |
| Subprocessors | — | `ok` | 200 | 8,091 | [trust.cal.com/subprocessors](https://trust.cal.com/subprocessors) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 4,320 | [cal.com/help/security/report-user](https://cal.com/help/security/report-user) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 8,992 | [cal.com/help/privacy-and-compliance/elev…](https://cal.com/help/privacy-and-compliance/elevenlabs) | Fetched cleanly. |
| Privacy & DPA | — | `ok` | 200 | 1,740 | [cal.com/help/privacy-and-compliance/goog…](https://cal.com/help/privacy-and-compliance/google-calendar-privacy) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 4,979 | [cal.com/help/security/blocklist](https://cal.com/help/security/blocklist) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 5,748 | [cal.com/docs/features/isolated-availability](https://cal.com/docs/features/isolated-availability) | Fetched cleanly. |
| Resilience & Status | — | `ok` | 200 | 4,209 | [cal.com/docs/features/team-availability-…](https://cal.com/docs/features/team-availability-booking) | Fetched cleanly. |
| Certifications & ISO | — | `ok` | 200 | 8,675 | [cal.com/iso27001](https://cal.com/iso27001) | Fetched cleanly. |
| Certifications & ISO | — | `ok` | 200 | PDF (656,851 B) | [trust.dc2ec7dfd5b2346f3b8e598357beb514.r2.cloudflarestorage.com/documents/934f2e84-cad5-4c0d-b87…](https://trust.dc2ec7dfd5b2346f3b8e598357beb514.r2.cloudflarestorage.com/documents/934f2e84-cad5-4c0d-b87d-0257497d47a2/09760cf3-47e8-4fbb-91cd-26116e67b030/Cal.com-Inc._-ISO_IEC-27001-Official-Certificate.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Content-Sha256=UNSIGNED-PAYLOAD&X-Amz-Credential=ea6f682031df695fa5ee8fdddfa557c3%2F20261228%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20261228T194239Z&X-Amz-Expires=60&X-Amz-Signature=ac521cba825de0b7960907ba5efa86e66be4b9ae3dde141393247bda60c8df5d&X-Amz-SignedHeaders=host&response-cache-control=private%2C%20no-store&response-content-disposition=attachment%3B%20filename%3D%22Cal.com-Inc._-ISO_IEC-27001-Official-Certificate.pdf%22%3B%20filename%2A%3DUTF-8%27%27Cal.com%252C%2520Inc._%2520-%2520ISO_IEC%252027001%2520Official%2520Certificate.pdf&response-content-type=application%2Fpdf&x-amz-checksum-mode=ENABLED&x-id=GetObject) | Public PDF fetched (656,851 bytes, 1,934 text chars via pdftotext). |
| Trust & Security | — | `ok` | 200 | 2,112 | [cal.com/help/welcome](https://cal.com/help/welcome) | Fetched cleanly. |
| Subprocessors | Vanta Trust Centre | `js_shell` | 200 | 0 | [app.vanta.com/browser-use.com/trust/663ixwje3d…](https://app.vanta.com/browser-use.com/trust/663ixwje3dj0nrvd17sfs/subprocessors) | Vanta Trust Centre detected — Minimal visible text extracted (0 chars); likely dynamic or empty shell. Request SOC 2 / ISO pack directly via this portal. |
| Vulnerability & Advisories | — | `ok` | 200 | 23,098 | [cal.com/help/llms.txt](https://cal.com/help/llms.txt) | Plain-text public disclosure fetched. |
| Trust & Security | — | `ok` | 200 | 2,491 | [cal.com/help/security/two-factor-authent…](https://cal.com/help/security/two-factor-authentication) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 5,981 | [cal.com/help/contacts](https://cal.com/help/contacts) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 1,915 | [cal.com/help/roles/make-user-an-org-admin](https://cal.com/help/roles/make-user-an-org-admin) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 52,742 | [cal.com/help/apps-and-integrations/sales…](https://cal.com/help/apps-and-integrations/salesforce) | Fetched cleanly. |
| Trust & Security | — | `ok` | 200 | 227 | [cal.com](https://cal.com) | Live TLS probe: TLSv1.3, HSTS=Yes. |
| Vulnerability & Advisories | — | `ok` | 200 | 127 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Cal&resultsPerPage=15) | Live NVD lookup complete: 0 product-matched CVE(s) out of 28470 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 19:42 GMT · Public vendor evidence only.*
