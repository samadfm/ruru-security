# Ruru Detection and Response: Email Security, ITDR, XDR and MDR

Owner: Claude. Version 0.2, 2026-12-01, after Antigravity attacker review MSG-0047 part A. Decision: ADR-023. Builds on `docs/PLATFORM.md`.

## 1. One picture

Ruru collects security signals from 4 places, turns them into RES events, detects threats with RDL rules, groups related alerts into **cases**, and lets admins (or an IT provider's security team) respond from 1 console.

| Source | Collected by | Examples |
|---|---|---|
| Endpoints | Ruru Agent | Processes, files, network, DNS, USB, Defender detections |
| Email | Ruru Server email connectors | Messages, links, attachments, sender authentication, inbox rules |
| Identity | Ruru Server identity connectors, plus the agent on domain controllers | Sign ins, MFA, role changes, app consents, Active Directory security events |
| Network | Agent DNS filter, firewall logs, optional syslog from routers and firewalls | Blocked domains, connections to known bad IPs |

All 4 share the same RES schema (new categories added in RES v0.2: `email`, `identity`, `case`), the same rule language (RDL gains a `source` field) and the same case and response model.

## 2. Email security

### 2.1 Supported platforms

| Platform | Connection | Phase |
|---|---|---|
| Microsoft 365 (Exchange Online) | Microsoft Graph with 2 separate app registrations created by the Ruru setup wizard (detection, and optional response); admin consent; certificate credentials, never client secrets; mailbox scope enforced by Exchange Online RBAC for Applications | 4 |
| Google Workspace (Gmail) | Gmail API and Admin SDK Reports API through 2 separate service accounts with domain wide delegation; `gmail.readonly` by default, `gmail.modify` only if quarantine is enabled | 4 |
| Other mail servers | Later: Ruru mail gateway mode (filtering relay in front of the mail server) | Later |

### 2.2 How messages reach Ruru

* **If the Ruru Server has a public HTTPS address:** Microsoft Graph change notifications (webhooks) on each mailbox tell Ruru about new mail within seconds. Every notification must match a known `subscriptionId`, the expected `tenantId` and that subscription's random `clientState`; bodies are size capped and rate limited before Ruru calls Graph, so floods cannot exhaust the tenant's Graph quota. Subscriptions are renewed automatically before they expire.
* **If the Server is only inside the office network (common for SMBs):** Ruru uses Microsoft Graph delta queries to poll each mailbox for changes every 60 seconds. No inbound port needed.
* **Gmail:** Gmail push notifications through Google Cloud Pub/Sub with a pull subscription, so no inbound port is needed either.

Honest limit: API based email security acts after the message is delivered, usually within seconds. It cannot reject mail at the front door like a gateway. In return it needs no change to mail routing and sees internal mail between staff too.

### 2.3 Analysis pipeline (per message)

1. **Sender trust:** SPF, DKIM and DMARC results taken only from the topmost `Authentication-Results` header stamped by the tenant's own receiving service (its `authserv-id` is checked) or from a validated ARC chain; any other authentication headers are treated as attacker controlled; reply to address different from sender; display name pretending to be a colleague or boss; lookalike domains (for example rnicrosoft.com); first time sender to this company.
2. **Links:** unwrap rewritten links by decoding their parameters only (Safe Links and similar formats); the Ruru Server never fetches or follows links, so it cannot be used to reach internal addresses, burn one time links or alert attackers; check every domain and URL against Ruru threat lists (`docs/research/threat-feeds.md`) and newly registered domains; flag links whose visible text and real address differ.
3. **Attachments:** hash lookup, then scanning in the reduced privilege `ruru-scanner` worker on the Server (ClamAV and YARA X) with hard limits: 25 MiB per attachment, archive nesting depth 3, 100 MiB total after decompression (and a ratio limit), 10 seconds per file, no network access, and operating system CPU and memory caps; anything over a limit is marked Suspicious rather than skipped. Flag macros, executables, password protected archives, HTML smuggling and disguised file types.
4. **Business email compromise language:** payment change requests, urgent gift card requests, invoice bank detail changes; rule based first, with optional local AI scoring later (`docs/AI.md`).
5. **Verdict:** Clean, Suspicious, Phishing, Malware, Spam, each with plain reasons shown to the admin.

### 2.4 Actions

| Verdict | Default action (changeable by policy) |
|---|---|
| Malware or Phishing | Move to a hidden Ruru Quarantine folder in the mailbox, alert the admin |
| Suspicious | Tag with an Outlook category such as Ruru: Be careful, alert the admin |
| Spam | Move to Junk |

Admins can release, delete or report false positives from the console. **Search and remove:** if a message is later found to be bad, the admin first sees a dry run (number of matching messages, sample senders and subjects), then removes every copy in 1 action (2 person approval above 5 mailboxes); every removed message id is written to the audit log.

Honest limit: the hidden quarantine folder stops accidental clicks, not an attacker who already controls the mailbox. Tenants that need full isolation can choose a dedicated quarantine mailbox instead.

### 2.5 What is stored

By default only metadata: sender, recipients, subject (can be hashed or redacted by policy, since subjects can contain one time codes or personal details), time, authentication results, link domains, attachment names and hashes, verdict and reasons. Message bodies are not copied to the Ruru Server, except quarantined messages, which stay in the user's own mailbox folder. Retention for email metadata: 90 days by default.

### 2.6 Microsoft 365 permissions (application)

Detection app (always):

| Permission | Why |
|---|---|
| `Mail.Read` | Read new mail for analysis |
| `MailboxSettings.Read` | Detect suspicious inbox rules |
| `User.Read.All` | Map mailboxes to users |
| `AuditLog.Read.All` and `Directory.Read.All` | Identity signals (section 3) |

Response app (optional, separate registration, only if the admin turns on automatic or 1 click response):

| Permission | Why |
|---|---|
| `Mail.ReadWrite` | Move messages to Junk or Quarantine, categories, search and remove |
| `MailboxSettings.ReadWrite` | Remove malicious inbox rules |
| `User.RevokeSessions.All` | Sign the user out everywhere |
| `User.EnableDisableAccount.All` | Block sign in |

Ruru never asks for `User.ReadWrite.All` or `Directory.ReadWrite.All`.

Excluded mailboxes (for example Legal or the CEO) are enforced at Microsoft's side with Exchange Online RBAC for Applications, so even a compromised Ruru Server cannot read them; Ruru side filtering is only a second layer. The wizard explains each permission in plain words before consent.

Google Workspace: domain wide delegation lets a service account act as any user and cannot be limited per organisational unit in the standard setup; the wizard says this plainly. Ruru uses separate service accounts for Gmail and for the Reports API, keeps their keys encrypted (section 7), and issues only short lived signed assertions.

## 3. ITDR: identity threat detection and response

### 3.1 Sources

| Source | Access | Notes |
|---|---|---|
| Microsoft Entra sign in logs | Microsoft Graph `auditLogs/signIns` | Needs a Microsoft Entra ID P1 or P2 licence (included in Microsoft 365 Business Premium). Near real time |
| Microsoft 365 unified audit log | Office 365 Management Activity API, content types `Audit.AzureActiveDirectory` and `Audit.Exchange` | Works without P1, so it covers Business Basic and Standard. Unified audit logging must be on. Data arrives with a delay, and the first data can take up to 12 hours after setup |
| Microsoft Entra audit logs | Microsoft Graph | Role changes, MFA method changes, app consents |
| Google Workspace | Admin SDK Reports API (login and admin activity) | To verify in implementation |
| On premises Active Directory | Ruru Agent on each domain controller reads the Security event log | Logon failures, lockouts, group membership changes, Kerberos ticket requests |

The connector setup screen tells the admin plainly which licence they have and how fresh their identity data will be.

### 3.2 Detections (first set)

* Sign in from a new country, or 2 countries too far apart in too little time
* Many failed MFA prompts for 1 user (MFA fatigue)
* 1 IP trying many accounts (password spray)
* New inbox rule forwarding mail outside the company, or deleting mail from finance contacts
* Admin role granted outside approved change windows
* User consent to a new app asking for mail or file access
* Legacy authentication sign ins
* Active Directory: new member of Domain Admins, account created and deleted quickly, unusual Kerberos service ticket requests

### 3.3 Responses

| Action | Microsoft 365 | Guardrail |
|---|---|---|
| Sign the user out everywhere | Revoke sign in sessions (`User.RevokeSessions.All`) | Admin approval or opted in playbook; never on break glass accounts |
| Block sign in | Set account disabled (`User.EnableDisableAccount.All`) | Never on break glass accounts; 2 person approval for any admin account |
| Remove malicious inbox rule | Delete the rule (`MailboxSettings.ReadWrite`) | Rule backed up first |
| Disable an Active Directory account | Through the agent on a domain controller | Off by default (section 3.4); 2 person approval |

The break glass list applies to every identity action, automatic or manual.

### 3.4 Domain controllers are tier 0

An agent that can change Active Directory makes the Ruru Server part of the most sensitive tier of the network. Therefore:

* Write actions on domain controllers (`ad.disable_account`) are disabled by default and can only be enabled by a local setting on each domain controller, never remotely by policy.
* Even when enabled, Ruru refuses to act on members of Domain Admins, Enterprise Admins and Schema Admins, the built in Administrator (RID 500), `krbtgt`, and computer accounts.
* Tenants that enable it must harden the Ruru Server to the same level as a domain controller; the setup guide lists the steps.

## 4. XDR: connecting the dots

* **Entity graph:** every event is linked to entities: user, device, mailbox, IP address, domain, URL, file hash, process. Every entity is scoped by `(tenant_id, type, value)`, so nothing can join across tenants. Shared infrastructure (NAT and VPN egress addresses, large CDNs, common SaaS domains) is excluded from automatic case merging, and a case holds at most 200 alerts before a new linked case is opened.
* **Cross source rules:** RDL sequence rules can join events from different sources on a shared entity. Example: phishing email delivered to Jane, then Jane's laptop resolves the same domain, then a new program starts from her Downloads folder, then Jane signs in from another country. Ruru raises 1 critical case, not 4 separate alerts.
* **Cases:** alerts that share entities within a time window are grouped automatically into a case with a timeline, affected users and devices, severity, and recommended response.
* **Simple view:** the case page tells the story in plain words first (what happened, what Ruru already did, what you should do), with the technical timeline underneath.

## 5. Response and playbooks

| Playbook | Steps |
|---|---|
| User clicked a phishing link | Remove the email everywhere, block the domain in web filtering, scan the device, revoke the user's sessions, ask the user to change password |
| Account takeover | Revoke sessions, block sign in, remove new inbox rules, list mail sent by the account in the last 24 hours, notify the admin |
| Ransomware on a device | Isolate the device, kill the process, quarantine files, check other devices for the same file hash, open a critical case |

Each step is a signed command from the fixed list. Each playbook can run in 3 modes: suggest only, run after 1 click approval, or run automatically (only for steps marked safe to automate). Every step is logged and reversible where possible.

Self protection against attackers who trigger our own playbooks: a **critical asset list** (domain controllers, the Ruru Server, hypervisors, devices tagged critical by admins) can never be isolated automatically; isolation there always needs a human, with 2 person approval. Automatic identity actions skip break glass accounts and are rate limited per tenant.

## 6. MDR: managed detection and response

Ruru gives an IT provider or a dedicated security team everything needed to run a 24 by 7 service for many client companies:

* **Triage queue** across all clients (Provider edition), sorted by severity and SLA time left. Every query is filtered by PostgreSQL row level security and by analyst to client permissions.
* **Case workflow:** assign, add notes and evidence, change status, escalate, close with a reason.
* **SLA timers** per client and severity, with breach warnings.
* **Client contacts and escalation lists**, with notifications by email, Microsoft Teams, Slack or webhook (for example to n8n, which can send SMS). Tenant configured webhooks cannot target loopback, link local or private network addresses unless the Server operator allow lists them (for a local n8n), which prevents server side request forgery.
* **Runbooks** linked to each rule, so any analyst handles the same alert the same way.
* **Reports:** monthly security report per client in plain language, plus technical appendix.

This is also a possible paid service for Sam's company later (Ruru MDR), built on the same open platform.

## 7. Storage and secrets

* Events in PostgreSQL time partitioned tables; defaults: endpoint 30 days, email metadata 90 days, identity 180 days, cases and audit log 2 years. All configurable.
* Cloud connector credentials (certificates and service account keys) encrypted at rest with a key held outside the database (key file with strict permissions, or HashiCorp Vault or a cloud KMS if the customer has one). Never shown again after setup.
* Every connector call is logged (who, what, when) for the customer's own audit.

## 8. Phasing

| Phase (ROADMAP) | Delivers |
|---|---|
| 3 | Endpoint detection and response, cases, playbooks on endpoints |
| 4 | Email security for Microsoft 365 and Google Workspace; inbox rule detection; search and remove |
| 4 | ITDR for Microsoft 365 (sign ins, audit, inbox rules) with session revoke and block |
| 6 | XDR cross source correlation, AI case summaries, on premises Active Directory ITDR |
| 6 | MDR workflow features in the Provider edition |
