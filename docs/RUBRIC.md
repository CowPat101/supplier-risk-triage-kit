# AI & SaaS Third-Party Supplier Risk Triage Rubric (v1.1)

This document defines the open-source tiering model and 22-check Third-Party Risk Management (TPRM) + AI/Agentic assessment rubric (18 core and AI checks plus 4 assurance checks) used by the **AI & SaaS Supplier Risk Triage Kit** (`srtk`). All assessments operate strictly on **100% public vendor evidence** fetched live at triage time.

## Core Principles

1. **Public evidence only**: Zero confidential questionnaires, NDA artefacts, or internal organisational records are stored or assumed.
2. **Evidence-backed ratings**: Every `GREEN`, `AMBER`, or `RED` rating must cite at least one live-fetched HTTP `200` public URL and a verbatim snippet from the extracted text.
3. **Honest `Ask Vendor` fallback**: If evidence is absent, ambiguous, or hidden behind bot protection (`403`/Cloudflare) or JavaScript-only portals, the check is marked `Ask Vendor` — never guessed from memory.
4. **Non-AI supplier support (`--no-ai`)**: When assessing a traditional non-AI supplier with `--no-ai`, the 7 **AI & Agentic Controls** are marked `N/A` while the 11 core TPRM, security, resilience, and privacy controls remain fully evaluated.

---

## Tiering Model

| Tier | Trigger Conditions | Recommended Review Depth |
| :--- | :--- | :--- |
| **Tier 1 (Deep Review)** | Autonomous write actions enabled (`--autonomous-writes`) or critical AI/agentic scope | Full security architecture, contractual DPA/AI addendum, and assume-breach review prior to production enablement. |
| **Tier 2 (Targeted Review)** | Touches internal or sensitive data (`--sensitive-data`), without autonomous write actions | Focused review resolving the 3–5 prioritised vendor gap questions prior to onboarding. |
| **Tier 3 (Fast-Track)** | Low-risk SaaS: no sensitive data and no autonomous write actions | Fast-track onboarding with standard access hygiene and resolution of any material `RED` or high-priority `Ask Vendor` gaps. |

---

## The 18 TPRM & AI/Agentic Checks

### 1. Core TPRM & Governance

| ID | Check | Green | Amber | Red | Ask Vendor |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **C01** | **ISO certifications & external attestations** | A current ISO 27001 certificate or SOC 2 Type II report is publicly available and was read. | Claimed only, offered on request, listed but not read, expired, or partial attestation (e.g. SOC 2 Type I or pen-testing alone). | Publicly states no independent audits or pen-testing programme. | No public ISO, SOC 2, or pen-test attestation fetched. |
| **C02** | **Data residency & cross-border transfers** | Hosting regions/data residency options AND lawful transfer safeguards (EU SCCs, UK IDTA/Addendum, DPF) documented. | Only hosting region OR partial transfer mechanism documented. | Unrestricted transfers with no stated lawful safeguard. | No public residency or cross-border transfer disclosure fetched. |
| **C03** | **DPA / GDPR / UK GDPR terms** | Public DPA covering GDPR/UK GDPR and lawful international transfer clauses. | GDPR or DPA referenced, but UK GDPR or self-serve DPA clarity missing. | GDPR/UK GDPR processor obligations or DPA refused. | No public DPA or GDPR/UK GDPR terms fetched. |
| **C04** | **Incident / breach notification SLA** | Contractual notification window of 72 hours or less (e.g. 24h, 48h, 72h). | Notification promised "without undue delay" without a numeric hour SLA. | SLA exceeds 72 hours or notification disclaimed. | No public incident/breach notification SLA fetched. |

### 2. Security & Resilience

| ID | Check | Green | Amber | Red | Ask Vendor |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **C05** | **SSO / MFA & RBAC** | SAML/OIDC SSO, MFA/2FA, and granular RBAC (and/or SCIM) confirmed. | Partial identity controls (e.g. SSO or MFA only) evidenced. | MFA or enterprise SSO unsupported. | No public docs confirming SSO, MFA, and RBAC fetched. |
| **C06** | **Encryption in transit / at rest** | Both TLS 1.2/1.3 in transit and AES-256 (or equivalent) at rest confirmed. | Only one of in-transit or at-rest encryption evidenced, or cipher unspecified. | Unencrypted storage or transmission disclosed. | No public encryption standards in transit and at rest fetched. |
| **C07** | **Business continuity (BCP/DR) & uptime SLA** | BCP/DR controls (backups, failover, or RTO/RPO) plus live status page or published uptime SLA. | Either public status page/uptime mention OR high-level backup statement without full BCP/DR detail. | Disclaims backups, disaster recovery, or availability commitments. | No public BCP/DR statement, SLA, or accessible status page fetched. |
| **C08** | **Vulnerability disclosure, `security.txt` & bug bounty** | Verified `/.well-known/security.txt` and/or coordinated VDP plus bug bounty programme. | Basic security reporting contact without full VDP safe-harbour or bug bounty details. | Prohibits security reporting with no disclosure channel. | No `security.txt`, VDP, or bug bounty programme fetched. |
| **C09** | **Public breach / CVE track record** | Live NVD CVE lookup and/or security advisory source verified with zero unresolved critical/high product CVEs. | Matched public CVEs or historical advisories retrieved; remediation verification needed. | Active unpatched critical vulnerabilities or severe recent breach disclosed. | No verifiable vendor advisory or CVE source fetched. |

### 3. Privacy & Supply Chain

| ID | Check | Green | Amber | Red | Ask Vendor |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **C10** | **Data retention & deletion** | Clear retention periods and customer/post-termination deletion timelines. | General deletion rights stated, but concrete timelines or backup purge windows unclear. | Indefinite retention or refusal to delete post-termination. | No concrete retention schedule or deletion SLA fetched. |
| **C11** | **Subprocessor transparency & change notice** | Public subprocessor register plus documented advance notice / subscription / objection rights. | Public subprocessor list exists, but change-notice or objection terms unclear. | Subprocessors added without customer disclosure or notice. | No accessible subprocessor register or change-notice policy fetched. |

### 4. AI & Agentic Controls *(marked `N/A` when `--no-ai` is set)*

| ID | Check | Green | Amber | Red | Ask Vendor |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **C12** | **Model-training defaults / opt-out** | Customer/API/business data excluded from AI model training by default. | Training applies on some tiers/features, with documented opt-out or higher-tier exclusion. | Customer content may train models with no clear commercial opt-out. | No explicit statement on AI model-training defaults fetched. |
| **C13** | **Zero-data-retention (ZDR) availability** | Documented ZDR option available for eligible API/enterprise plans. | Short-lived abuse-monitoring logs or restricted/custom ZDR only. | ZDR explicitly unavailable; long-term prompt retention enforced. | No public evidence confirming or ruling out ZDR fetched. |
| **C14** | **Tool/connector read-vs-write permissions** | Granular OAuth/API scopes or roles separating read-only from write/execute permissions. | Integrations/API keys exist, but read-vs-write scoping is unclear. | Broad admin/write credentials required with no scoping. | No public docs on connector/tool read-vs-write permissions fetched. |
| **C15** | **Untrusted-data & prompt-injection boundaries** | Documented prompt-injection defences, sandboxing, or untrusted-content isolation. | General AI safety mention without architectural isolation detail. | Untrusted content fed directly to privileged tools with no isolation. | No technical docs on prompt-injection boundaries fetched. |
| **C16** | **Human-in-the-loop approval gates** | Configurable human approval gates or confirmation prompts before write/tool execution. | Manual review mentioned informally without enforcement controls. | Autonomous writes run with no approval-gate option. | No public evidence of human-in-the-loop approval gates fetched. |
| **C17** | **Autonomous action audit logs** | Comprehensive audit/activity logs for user/API/automated actions with export or SIEM streaming. | Basic activity logs mentioned; automated coverage or SIEM export unclear. | Automated/API actions excluded from customer audit logs. | No public documentation on action audit logs fetched. |
| **C18** | **Third-party LLM / subprocessor chaining** | Downstream LLM providers explicitly named (with data-handling posture) or first-party hosting confirmed. | Third-party AI services referenced generally without clear provider/routing detail. | Undisclosed third-party AI routing allowing retention/training. | No public disclosure on third-party LLM chaining fetched. |

---

## Assurance checks C19–C22

Four further checks are on by default. See [ASSURANCE.md](ASSURANCE.md).

## Fetched Document Categories

During triage, every live-fetched public page, `security.txt`, NVD feed, or public PDF certificate/whitepaper is classified into one of seven categories:

1. **Certifications & ISO** — ISO 27001/27701/22301/42001 pages and PDFs, SOC 2, compliance overviews
2. **Trust & Security** — Trust centres, security overviews, architecture whitepapers
3. **Privacy & DPA** — Privacy policies, DPAs, GDPR/UK GDPR notices, data residency terms
4. **Subprocessors** — Public subprocessor registers and change-notification pages
5. **Resilience & Status** — Public status pages, BCP/DR statements, uptime SLAs
6. **Vulnerability & Advisories** — `/.well-known/security.txt`, bug bounty, VDP, advisories, live NVD CVE lookups
7. **AI Governance** — AI privacy/security FAQs, model-training and ZDR documentation

---

## Follow-Up Question Prioritisation

Each Triage Brief automatically selects **3 to 5 targeted follow-up questions**:

1. `N/A` checks are excluded.
2. Findings are ordered by severity: `RED` → `ASK_VENDOR` → `AMBER`.
3. Within each severity band, checks are weighted by the active use-case context:
   - `--autonomous-writes` prioritises agentic controls (**C14, C15, C16, C17**) plus **C12, C13**.
   - `--sensitive-data` prioritises data handling, residency, and legal controls (**C02, C03, C04, C06, C10, C11, C12, C13, C18**).
   - Non-AI (`--no-ai`) focuses exclusively on Core TPRM, Security & Resilience, and Privacy & Supply Chain (**C01–C11**).
