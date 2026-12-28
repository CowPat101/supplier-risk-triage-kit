# Supplier Risk Triage Brief — Anthropic

**Tier:** **Tier 1 (Deep Review)** | **Primary URL:** [https://www.anthropic.com](https://www.anthropic.com) | **Assessed:** 2026-12-28 18:49 GMT

**Use case:** Autonomous AI engineering and document-processing agents with tool execution  
**Context flags:** Sensitive data: `Yes` · Autonomous writes: `Yes` · AI/Agentic scope: `Applicable`

> **Tiering rationale:** Assigned Tier 1 (Deep Review) because the intended use case involves autonomous write actions alongside sensitive or internal data.  
> **Recommended action:** Flag for full security architecture, contractual DPA/AI addendum, and assume-breach review prior to production enablement.

## Executive Summary

| Green | Amber | Red | Ask Vendor | N/A | Public Pages Fetched |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **11** | **3** | **0** | **4** | **0** | **18 ok** / 0 blocked / 1 JS-shell (19 total) |

> *100% public vendor evidence only. Every GREEN, AMBER, and RED finding cites live HTTP 200 public URLs fetched during this run. Absent or blocked evidence is marked `Ask Vendor`.*

## Assessment Breakdown (18 Checks)

### Core TPRM & Governance

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C01` | **ISO certifications & external attestations** | **AMBER** | Partial assurance evidenced (Penetration Testing, SOC 2 (type unspecified)); SOC 2 Type II or ISO 27001 not explicitly confirmed. <br>*"`Anthropic engages qualified external assessors for the completion of annual penetration testing of systems that process Customer Data to identify vulnerabilities and attack vectors that can be used to exploit those systems, and…`"* | [anthropic.com/legal/data-processing-addendum](https://www.anthropic.com/legal/data-processing-addendum) |
| `C02` | **Data residency & cross-border transfers** | **AMBER** | Public pages confirm cross-border transfer mechanisms, but regional data residency options were not fully detailed. <br>*"`Standard contractual clauses: The European Commission has approved contractual clauses under Article 46 GDPR that allows companies in the EEA to transfer data outside the EEA.`"* | [anthropic.com/legal/privacy](https://www.anthropic.com/legal/privacy) · [anthropic.com/legal/data-processing-addendum](https://www.anthropic.com/legal/data-processing-addendum) · [atlassian.com/legal/privacy-policy](https://www.atlassian.com/legal/privacy-policy) |
| `C03` | **DPA / GDPR / UK GDPR terms** | **GREEN** | Public legal pages confirm DPA, UK GDPR, SCCs terms. <br>*"`Data submitted through the Services will be processed in accordance with the Anthropic Data Processing Addendum (“DPA”), which is incorporated into these Terms by reference.`"* | [anthropic.com/legal/commercial-terms](https://www.anthropic.com/legal/commercial-terms) · [anthropic.com/legal/service-specific-terms](https://www.anthropic.com/legal/service-specific-terms) · [atlassian.com/legal/product-terms](https://www.atlassian.com/legal/product-terms) |
| `C04` | **Incident / breach notification SLA** | **GREEN** | Public terms specify a security/breach notification SLA of 48 hours (within 72h threshold). <br>*"`Anthropic will notify Customer in writing without undue delay, but in any event within 48 hours, after becoming aware of any Security Breach, and will assist Customer in complying with Customer’s obligations under Applicable…`"* | [anthropic.com/legal/data-processing-addendum](https://www.anthropic.com/legal/data-processing-addendum) |

### Security & Resilience

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C05` | **SSO / MFA & RBAC** | **GREEN** | Public security pages confirm SSO (SAML/OIDC), MFA/2FA, RBAC/SCIM. <br>*"`SSO via Anthropic’s primary IDP is enforced for all systems with access to, or that store or maintain, Customer Data.`"* | [anthropic.com/legal/data-processing-addendum](https://www.anthropic.com/legal/data-processing-addendum) |
| `C06` | **Encryption in transit / at rest** | **GREEN** | Public security pages confirm encryption both in transit and at rest. <br>*"`Anthropic utilizes industry standard encryption methods for protection of Customer Data, including a minimum of AES-256 for data at rest, and TLS1.2+ for data in transit over public networks.`"* | [anthropic.com/legal/data-processing-addendum](https://www.anthropic.com/legal/data-processing-addendum) |
| `C07` | **Business continuity (BCP/DR) & uptime SLA** | **GREEN** | Public pages confirm BCP/DR, Uptime SLA, Public Status Page. <br>*"`• Business Continuity and Disaster Recovery`"* | [anthropic.com/legal/data-processing-addendum](https://www.anthropic.com/legal/data-processing-addendum) · [atlassian.com/legal/product-terms](https://www.atlassian.com/legal/product-terms) · [status.claude.com](https://status.claude.com/) |
| `C08` | **Vulnerability disclosure, security.txt & bug bounty** | **GREEN** | Verified /.well-known/security.txt and public vulnerability disclosure / bug bounty programme. <br>*"`Contact: https://hackerone.com/4f1f16ba-10d3-4d09-9ecc-c721aad90f24/embedded_submissions/new \| Expires: 2027-11-01T00:00:00.000Z \| Preferred-Languages: en \| Canonical: https://anthropic.com/.well-known/security.txt`"* | [anthropic.com/.well-known/security.txt](https://www.anthropic.com/.well-known/security.txt) · [privacy.claude.com/en](https://privacy.claude.com/en/) |
| `C09` | **Public breach / CVE track record** | **AMBER** | Live NVD lookup matched 6 product CVE(s) (CVE-2026-21852, CVE-2026-22561, CVE-2026-34450, CVE-2026-34451); verify remediation and affected versions. <br>*"`CVE-2026-21852 [HIGH (CVSS 7.5), 2026-01-21]: Claude Code is an agentic coding tool. Prior to version 2.0.65, vulnerability in Claude Code's project-load flow allowed malicious repositories to exfiltrate data including Anthropic…`"* | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=anthropic&resultsPerPage=15) |

### Privacy & Supply Chain

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C10` | **Data retention & deletion** | **GREEN** | Public policies specify customer data retention periods and deletion/erasure timelines. <br>*"`You also are able to delete individual conversations, which will be removed immediately from your conversation history and automatically deleted from our back-end within 30 days.`"* | [anthropic.com/legal/privacy](https://www.anthropic.com/legal/privacy) · [anthropic.com/legal/data-processing-addendum](https://www.anthropic.com/legal/data-processing-addendum) · [atlassian.com/legal/atlassian-customer-agreement](https://www.atlassian.com/legal/atlassian-customer-agreement) |
| `C11` | **Subprocessor transparency & change notice** | **GREEN** | Public subprocessor register and advance change-notification / objection process are documented. <br>*"`In the event that Anthropic wishes to appoint an additional Subprocessor: (a) Anthropic will provide Customer reasonable notice of the new Subprocessor prior to giving the Subprocessor access to Customer Personal Data; and (b)…`"* | [anthropic.com/legal/data-processing-addendum](https://www.anthropic.com/legal/data-processing-addendum) · [anthropic.com/legal/privacy](https://www.anthropic.com/legal/privacy) · [atlassian.com/legal/product-terms](https://www.atlassian.com/legal/product-terms) |

### AI & Agentic Controls

| ID | Check | Status | Evidence Summary & Verbatim Snippet | Exact Public Source(s) |
| :--- | :--- | :---: | :--- | :--- |
| `C12` | **Model-training defaults / opt-out** | **GREEN** | Public pages explicitly state business/API/customer data is not used to train AI models by default. <br>*"`Models identify general patterns in text in order to help people create new content, and they do not have access to or pull from the original training data once the models have been trained.`"* | [anthropic.com/legal/non-user-privacy-policy](https://www.anthropic.com/legal/non-user-privacy-policy) · [anthropic.com/legal/consumer-terms](https://www.anthropic.com/legal/consumer-terms) |
| `C13` | **Zero-data-retention (ZDR) availability** | **GREEN** | Public documentation confirms Zero-Data-Retention (ZDR) or non-persistence of AI prompts/inputs. <br>*"`For clarity, this supersedes any modified retention commitments (e.g., ZDR) provided by Anthropic that may otherwise apply to Customer’s use of the Services.`"* | [anthropic.com/legal/service-specific-terms](https://www.anthropic.com/legal/service-specific-terms) |
| `C14` | **Tool/connector read-vs-write permissions** | **Ask Vendor** | No public documentation detailing read-vs-write permission scoping for tools, connectors, or API tokens was found in the fetched pages. | — |
| `C15` | **Untrusted-data & prompt-injection boundaries** | **Ask Vendor** | No public technical documentation on prompt-injection mitigations or untrusted-data isolation boundaries was found in the fetched pages. | — |
| `C16` | **Human-in-the-loop approval gates** | **Ask Vendor** | No public evidence of configurable human-in-the-loop approval gates before write or tool actions was found in the fetched pages. | — |
| `C17` | **Autonomous action audit logs** | **Ask Vendor** | No public documentation describing customer-accessible audit logs for user or autonomous actions was found in the fetched pages. | — |
| `C18` | **Third-party LLM / subprocessor chaining** | **GREEN** | Public docs explicitly disclose downstream AI/LLM model providers or confirm first-party model hosting. <br>*"`Customer may not and must not attempt to (a) access the Services to build a competing product or service, including to train competing AI models or resell the Services except as expressly approved by Anthropic; (b) reverse…`"* | [anthropic.com/legal/commercial-terms](https://www.anthropic.com/legal/commercial-terms) · [anthropic.com/legal/non-user-privacy-policy](https://www.anthropic.com/legal/non-user-privacy-policy) |

## Targeted Follow-Up Questions (Prioritised)

1. **[C15 — Untrusted-data & prompt-injection boundaries | Ask Vendor]** What architectural controls does Anthropic enforce to prevent indirect prompt injection and isolate untrusted external content from privileged actions in Autonomous AI engineering and document-processing agents with tool execution?
2. **[C17 — Autonomous action audit logs | Ask Vendor]** Do Anthropic's audit logs record every automated/agentic tool invocation (actor, target, payload summary, timestamp), how long are logs retained, and can they stream to our SIEM?
3. **[C14 — Tool/connector read-vs-write permissions | Ask Vendor]** Can Anthropic's connectors, integrations, and API tokens be restricted to least-privilege read-only scopes, and how are write permissions isolated for Autonomous AI engineering and document-processing agents with tool execution?
4. **[C16 — Human-in-the-loop approval gates | Ask Vendor]** Can administrators enforce mandatory human-in-the-loop approval gates in Anthropic before any state-changing, external, or destructive action executes for Autonomous AI engineering and document-processing agents with tool execution?
5. **[C01 — ISO certifications & external attestations | AMBER]** Can Anthropic provide its latest SOC 2 Type II report, active ISO certificates (ISO 27001, 27701, 22301, 42001 where held) with scope statements, and most recent third-party penetration test executive summary under NDA?

## Pulled Public Documentation & Fetch Log

All fetches executed live at **2026-12-28 18:49 GMT** using polite public HTTP requests.

| Category | Outcome | HTTP | Chars / Type | Exact Public URL | Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Trust & Security | `ok` | 200 | 2,198 | [anthropic.com](https://www.anthropic.com) | Fetched cleanly. |
| Trust & Security | `ok` | 200 | 241 | [trust.anthropic.com](https://trust.anthropic.com/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 25,179 | [anthropic.com/legal/commercial-terms](https://www.anthropic.com/legal/commercial-terms) | Fetched cleanly. |
| Resilience & Status | `ok` | 200 | 9,286 | [status.claude.com](https://status.claude.com/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 41,855 | [anthropic.com/legal/privacy](https://www.anthropic.com/legal/privacy) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 430 | [anthropic.com/.well-known/security.txt](https://www.anthropic.com/.well-known/security.txt) | Plain-text public disclosure fetched. |
| AI Governance | `ok` | 200 | 613 | [privacy.claude.com/en](https://privacy.claude.com/en/) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 6,964 | [anthropic.com/legal/service-specific-terms](https://www.anthropic.com/legal/service-specific-terms) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 29,723 | [atlassian.com/legal/product-terms](https://www.atlassian.com/legal/product-terms) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 3,582 | [anthropic.com/legal/credit-terms](https://www.anthropic.com/legal/credit-terms) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 34,674 | [anthropic.com/legal/consumer-terms](https://www.anthropic.com/legal/consumer-terms) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 35,466 | [anthropic.com/legal/data-processing-addendum](https://www.anthropic.com/legal/data-processing-addendum) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 68,421 | [atlassian.com/legal/privacy-policy](https://www.atlassian.com/legal/privacy-policy) | Fetched cleanly. |
| Subprocessors | `ok` | 200 | 241 | [trust.anthropic.com/subprocessors](https://trust.anthropic.com/subprocessors) | Fetched cleanly. |
| Resilience & Status | `js_shell` | 200 | 0 | [slack.com/oauth/v2/authorize](https://slack.com/oauth/v2/authorize?client_id=411775940161.1292941066582&redirect_uri=https%3A%2F%2Fsubscriptions.statuspage.io%2Fauth%2Fslack%2Fcallback%3Fpage_code%3Dtymt9n04zgry&scope=app_mentions%3Aread%2Cchannels%3Ajoin%2Cchannels%3Aread%2Cchat%3Awrite%2Cchat%3Awrite.customize%2Cchat%3Awrite.public%2Cgroups%3Aread%2Cincoming-webhook%2Cteam%3Aread%2Cim%3Ahistory&state=faeb6e26d39216cda75b470f1d89a7dc87b956ba6830169d) | Minimal visible text extracted (0 chars); likely dynamic or empty shell. |
| Privacy & DPA | `ok` | 200 | 56,818 | [atlassian.com/legal/atlassian-customer-agreement](https://www.atlassian.com/legal/atlassian-customer-agreement) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 4,694 | [anthropic.com/legal/consumer-health-data-priva…](https://www.anthropic.com/legal/consumer-health-data-privacy-policy) | Fetched cleanly. |
| Privacy & DPA | `ok` | 200 | 21,252 | [anthropic.com/legal/non-user-privacy-policy](https://www.anthropic.com/legal/non-user-privacy-policy) | Fetched cleanly. |
| Vulnerability & Advisories | `ok` | 200 | 1,477 | [services.nvd.nist.gov/rest/json/cves/2.0](https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=anthropic&resultsPerPage=15) | Live NVD lookup complete: 6 product-matched CVE(s) out of 28 keyword hits. |

---
*Generated by AI & SaaS Supplier Risk Triage Kit (rubric v1.1.0) · 2026-12-28 18:49 GMT · Public vendor evidence only.*
