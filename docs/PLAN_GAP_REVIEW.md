# Ruru plan versus live build: gap review

Date: 2026-12-02. Author: Claude, at Sam's request after his first live test. To be verified by Antigravity (code truth) and Gemini (missing versus competitors).

Status words:
* LIVE: works in the console on Sam's PC today.
* PARTIAL: some of it works, the rest is missing.
* CODE ONLY: a library or agent module exists, but there is no API endpoint or console screen, so Sam cannot use it.
* NOT STARTED: only in documents.
* DEFERRED: Sam decided later (white label, cloud edition).

Source of truth for the plan: ADR-021 to ADR-036, docs/DEVICE_MANAGEMENT.md, docs/DETECTION_RESPONSE.md, docs/FEATURES.md, docs/NOTEBOOKLM_BRIEF.md, docs/REMOTE_ACCESS.md, TASKS.md. API truth: internal/server/api/router.go has 31 routes (setup, sign in, sessions, dashboards, Clients, tokens, installer, devices, modules, policies, alerts, SMTP). Nothing else is exposed.

## 1. Users, sign in and access (ADR-032 A, B, C)

| # | Planned | Status | Gap |
|---|---|---|---|
| 1.1 | Owner created in wizard, passkey | LIVE | Wizard forces passkey; password field is optional and unclear |
| 1.2 | Owner own password plus MFA (TOTP or passkey), recovery codes | PARTIAL | Recovery codes shown; no password sign in path, no TOTP, no MFA management page |
| 1.3 | Invite MSP staff by email, roles (Owner, Admin, Technician, Analyst, Viewer) | NOT STARTED | Team page has no invite; no team API |
| 1.4 | Client users: Client admins and Client viewers, invited from the MSP's email domain, see only their Client | NOT STARTED | admin_roles table exists, no API, no console, no invite email |
| 1.5 | Per Client sign in address and branding of the sign in page with the MSP name | NOT STARTED | Same console, role decides access |
| 1.6 | SSO with OpenID Connect for MSP staff (Entra ID, Google Workspace, Okta, Keycloak, Authentik) | CODE ONLY | internal/server/oidc verifies tokens; no token endpoint call (T-064, needs SSRF guarded client), no settings screen, no sign in button |
| 1.7 | SSO per Client (the Client's own Entra ID or Google) | NOT STARTED | Depends on 1.6 and 1.4 |
| 1.8 | Match SSO accounts by issuer plus subject, invite first, no auto creation | CODE ONLY | In oidc package; not wired |
| 1.9 | SAML, SCIM provisioning | NOT STARTED (planned later) | Keep later |
| 1.10 | Session list and sign out other sessions | PARTIAL | API exists; check console screen |
| 1.11 | Passkey step up for risky actions, 2 admin approvals (ADR-029) | CODE ONLY | internal/approval done; no command pipeline uses it yet |
| 1.12 | API keys per Client, hashed, expiry (T-068) | NOT STARTED | |
| 1.13 | Break glass recovery CLI (T-077) | NOT STARTED | |

## 2. Clients and onboarding (ADR-025, ADR-034)

| # | Planned | Status | Gap |
|---|---|---|---|
| 2.1 | Create Clients, self Client | LIVE | Wizard wording confusing |
| 2.2 | Client contacts (who receives alerts and reports) | PARTIAL | contact_email only; no contact list, no per contact alert choice |
| 2.3 | Enrollment tokens with max uses, expiry, revoke, approval mode | PARTIAL | Create works; no token list, no revoke, no approval toggle in console |
| 2.4 | Installer bundle with ordered Server addresses (LAN plus public) | PARTIAL | Bundle has 1 address, currently localhost; laptops will fail |
| 2.5 | Installers: Windows MSI or EXE, Linux deb and rpm, macOS pkg | PARTIAL | PowerShell script only |
| 2.6 | Choose protection per Client, Recommended template, plans and entitlements (3 layers) | PARTIAL | Page exists; plans and free versus paid split waiting for Sam (T-046) |
| 2.7 | Device groups and tags, policy per group | NOT STARTED | device_groups table exists |

## 3. Device visibility (DEVICE_MANAGEMENT section 4)

| # | Planned | Status | Gap |
|---|---|---|---|
| 3.1 | OS, disks, score, Defender status | LIVE | |
| 3.2 | Software list | LIVE after MSG-0107 build swap | |
| 3.3 | Hardware (model, serial, CPU, RAM, TPM, Secure Boot) | CODE ONLY or not shown | Antigravity A4 |
| 3.4 | Network (adapters, IPs, Wi Fi, public IP, listening ports) | NOT SHOWN | |
| 3.5 | Users and last sign in, local admins | NOT SHOWN | |
| 3.6 | Services, startup items | NOT SHOWN | |
| 3.7 | Performance (CPU, RAM, disk use) and agent own use | NOT SHOWN | |
| 3.8 | Activity timeline per device | NOT STARTED | |
| 3.9 | Live updates without refresh (server sent events) | NOT STARTED | 30 s polling added instead |

## 4. Control: settings with drift repair (ADR-027, ADR-029)

| # | Planned | Status | Gap |
|---|---|---|---|
| 4.1 | Defender settings on or off (real time, cloud, PUA, behaviour, network protection, CFA, ASR rules one by one, scan schedule) | CODE ONLY | internal/agent/settings engine plus floor exist; no policy editor in console, no per setting desired versus actual view |
| 4.2 | Tamper Protection read and report | LIVE (read) | |
| 4.3 | Firewall profiles and rules | CODE ONLY or NOT STARTED | |
| 4.4 | BitLocker enable, key escrow (zero knowledge), view key with audit | NOT STARTED (T-050) | |
| 4.5 | Windows hardening (UAC, SMBv1, RDP, NLA, screen lock, guest, autorun, PowerShell logging, LSA protection, SMB signing) | CODE ONLY partly | |
| 4.6 | USB control (block, read only, allow list) | NOT STARTED | |
| 4.7 | Local admin password rotation (LAPS style) | NOT STARTED | |
| 4.8 | Recommended and Strict presets with audit mode and exclusions (path, hash, signer) | PARTIAL | Buttons exist; no explanation, no diff, no exclusions |

## 5. Response actions (ADR-029)

| # | Planned | Status | Gap |
|---|---|---|---|
| 5.1 | Scan now (quick, full, custom) from console | NOT STARTED in console | |
| 5.2 | Isolate and release, offline release code | CODE ONLY | internal/server/isolation tests only; no command endpoint |
| 5.3 | Kill process, quarantine and restore file, block hash (WDAC) | CODE ONLY or NOT STARTED | |
| 5.4 | Defender threat list, remove, restore from quarantine | NOT STARTED in console | |
| 5.5 | Safe uninstall (MSI, Store, signed uninstaller) | CODE ONLY (T-091) | |
| 5.6 | Collect evidence | NOT STARTED | |
| 5.7 | Signed script library | NOT STARTED (T-053) | |
| 5.8 | Approvals page (pending second admin) | NOT STARTED | |
| 5.9 | Command pipeline: signed commands, agent verifies approvals, results back | NOT STARTED end to end | This is the backbone for 5.1 to 5.8 |

## 6. Patching

| # | Planned | Status | Gap |
|---|---|---|---|
| 6.1 | Windows Update scan, missing updates with severity | PARTIAL | Count only on device page; Patches page empty |
| 6.2 | Install with maintenance windows and reboot rules | NOT STARTED (T-051) | |
| 6.3 | Third party apps from signed catalogue | NOT STARTED | |
| 6.4 | Linux apt and dnf | NOT STARTED | |

## 7. Alerts, notifications, reports (ADR-032 E, ADR-034 point 3)

| # | Planned | Status | Gap |
|---|---|---|---|
| 7.1 | SMTP set once by the installation, presets, test | LIVE (screen) | Not yet used to send anything |
| 7.2 | Microsoft 365 Graph and Gmail API sending | NOT STARTED | |
| 7.3 | Alert rules per Client, severity, digest, quiet hours, escalation, storm cap, agent offline alert | NOT STARTED (T-066) | |
| 7.4 | Teams, Slack, signed webhooks | NOT STARTED | |
| 7.5 | Weekly and monthly Client reports from the MSP domain; 1 page executive PDF | NOT STARTED (T-088 partly) | |
| 7.6 | Alerts list and acknowledge | LIVE | No alerts generated yet by real detections |

## 8. Antivirus and detection (ADR-032 F, DETECTION_RESPONSE)

| # | Planned | Status | Gap |
|---|---|---|---|
| 8.1 | Defender status | LIVE | |
| 8.2 | Defender detections shown and remediated from console | NOT STARTED | |
| 8.3 | Ruru YARA-X scanner, fleet hunting | NOT STARTED | |
| 8.4 | Threat feed reputation (hash, domain, IP) | NOT STARTED | |
| 8.5 | EDR telemetry (ETW), RDL rules, cases | CODE ONLY (sense, mind) not in server | |
| 8.6 | Ransomware canaries, foothold hunting, shadow copy deletion alert | NOT STARTED (T-096) | |
| 8.7 | Agent self protection and tamper alerts | NOT STARTED (T-080) | |
| 8.8 | Linux engine (posture, fanotify, auditd, on demand ClamAV or YARA) | NOT STARTED | |
| 8.9 | Web protection DNS filter, camera and microphone watch | NOT STARTED (later phases) | |

## 9. Integrations (ADR-036)

| # | Planned | Status | Gap |
|---|---|---|---|
| 9.1 | Connector framework, token lifecycle, guarded outbound client | NOT STARTED (T-093) | Integrations page does not exist |
| 9.2 | Entra ID and Microsoft 365 (risky sign ins, MFA coverage, forwarding rules, OAuth consents, oversharing) | NOT STARTED (T-094) | |
| 9.3 | Email security for Microsoft 365 and Gmail (phishing, links, attachments, remove from all mailboxes) | NOT STARTED | Email page is a placeholder |
| 9.4 | ITDR responses (revoke sessions, block sign in, remove rule) | NOT STARTED | |
| 9.5 | Defender for Endpoint or Business, SentinelOne | NOT STARTED | |
| 9.6 | Google Workspace | NOT STARTED | |
| 9.7 | PSA: HaloPSA, ConnectWise, Autotask | NOT STARTED (T-095) | |
| 9.8 | NinjaOne, syslog and webhook ingest | NOT STARTED | |
| 9.9 | Community connectors in WebAssembly | NOT STARTED (T-097) | |
| 9.10 | Connector health page | NOT STARTED | |

## 10. Data security (Matters.AI style, ADR-034 point 7)

| # | Planned | Status | Gap |
|---|---|---|---|
| 10.1 | Discover databases on devices (SQL Server, PostgreSQL, MySQL) | NOT STARTED (T-090, ADR-035 not written) | |
| 10.2 | Exposure checks (bound to all interfaces, TLS, dumps and backups in public folders) | NOT STARTED | |
| 10.3 | Sensitive data classification on the agent, NZ aware (IRD, NHI, bank accounts), counts only leave | NOT STARTED | internal/vault exists from the early desktop design; check reuse |
| 10.4 | File share and cloud oversharing (SharePoint, OneDrive, Google Drive) | NOT STARTED | |

## 11. Remote access (ADR-028)

| # | Planned | Status | Gap |
|---|---|---|---|
| 11.1 | Consent first remote desktop, end to end encrypted relay | NOT STARTED (T-054) | |

## 12. End user experience on the device

| # | Planned | Status | Gap |
|---|---|---|---|
| 12.1 | Tray icon with owl logo, status, Scan now, last scan | NOT STARTED | New from Sam today |
| 12.2 | USB insertion scan prompt | NOT STARTED | |
| 12.3 | Consent dialog for remote sessions | NOT STARTED | |
| 12.4 | Ruru logo and brand assets | NOT STARTED | |

## 13. Platforms

| # | Planned | Status | Gap |
|---|---|---|---|
| 13.1 | Server on Windows | LIVE | |
| 13.2 | Server on Linux (.deb, .rpm, Docker Compose) | CODE ONLY (packaging in review) | Not tested |
| 13.3 | Agent on Linux | PARTIAL | Binary builds; collectors limited |
| 13.4 | macOS basic agent | NOT STARTED (T-060) | |

## 14. Operations and release (ADR-033)

| # | Planned | Status | Gap |
|---|---|---|---|
| 14.1 | Backup and restore | NOT STARTED (T-067) | |
| 14.2 | Server and agent self update with signed packages (TUF, rings) | NOT STARTED | Sam swaps binaries by hand |
| 14.3 | Audit log page | PARTIAL | Chain in DB; Activity page needs real data and export |
| 14.4 | Retention and privacy export or delete per Client | NOT STARTED | |
| 14.5 | Health and metrics, log redaction | NOT STARTED (T-076) | |
| 14.6 | Signed policy envelope to agents | NOT STARTED | Known M1 gap |
| 14.7 | GitHub organisation, CI, public repo files | NOT STARTED (T-061, T-070) | |

## Corrections after Antigravity's code check (MSG-0112)

1. 1.3 and 1.4 staff and Client user invites: CODE ONLY, not NOT STARTED. internal/server/auth has CreateInvite, AcceptInviteAtomic, roles owner, msp_admin, msp_tech, client_admin, client_viewer and tenant scoping. Missing: /api/v1/team routes, invite email, Team page modal.
2. 1.10 sessions: API live, console screen missing.
3. 2.4 installer addresses, 3.3 hardware and 3.7 agent health: LIVE after the Wave 1 swap (MSG-0111). TPM, Secure Boot, model and serial still missing.
4. 3.4 network adapters: CODE ONLY (collected, not sent).
5. 4.1, 4.3, 4.5 settings: CODE ONLY with real Windows appliers and the floor; needs desired versus actual report and a policy editor.
6. 4.8 presets: PARTIAL (comparison live); audit mode and exclusions pending.
7. 5.2, 5.3, 5.5 isolation, kill, quarantine, WDAC block, safe uninstall: CODE ONLY in internal/guard, all waiting on the command pipeline (5.9).
8. 7.1 SMTP: LIVE and really sends; not yet used by invites, alerts or reports. 7.5 report rendering: CODE ONLY.

Added items that were missing from this review: score history table for trends; Authenticode code signing of binaries and installers; offline sweep worker with agent offline alert; agent binary download from the Server with hash check (blocks laptop installs today); WMI to native API migration for agent memory.

## 15. Features MSPs pay for that were not in our plan (Gemini, docs/research/missing-features-gemini.md)

| Rank | Feature | Open source and self hosted | Decision proposal |
|---|---|---|---|
| 1 | Risk based vulnerability management: software inventory matched to NVD, OSV, CISA KEV and EPSS; end of life OS and apps; CIS and Essential Eight mapping | Yes, all feeds are free | Add to Stage 4 next to patching |
| 2 | Backup posture: Windows Server Backup, Veeam, Acronis, Macrium job health; VSS shadow deletion alert and block | Yes | Add to Stage 3 (agent self defence) and Stage 4 |
| 3 | External attack surface per Client: open ports on public IPs, TLS expiry, SPF DKIM DMARC, lookalike domains; leaked credentials through a bring your own key connector (HIBP, Dehashed) | Surface yes; leaks need the Client's own API key | Add to Stage 6; also a sales prospect report |
| 4 | Cyber insurance and framework gap reports (Essential Eight, CIS v8, NZ ISM basics) | Yes | Add to Stage 5 reports |
| 5 | LAN network discovery through an agent acting as probe: ARP, SNMP, firewall and switch firmware, config backup and diff over SSH or API | Yes | Stage 7; scanning only when the admin enables it per Client (ADR-030 forbids discovery for finding the Server, not for inventory) |
| 6 | User requested app approval: blocked installer, user asks from the tray, technician approves in 1 click (WDAC signer and path rules) | Yes | Stage 3 with the tray |
| 7 | Microsoft 365 licence waste, hardware warranty dates, shadow IT (browser extensions, OAuth grants) | Mostly yes | Stage 6 |
| 8 | Escalation partner role: a scoped SOC analyst role so an outside MDR or master MSP can triage at night without full admin | Yes | Stage 2 roles design, used in Stage 5 |
| 9 | Off network DNS filtering and newly registered domain blocking | Yes (already in FEATURES as Web protection, phase 4) | Stage 7 |
| 10 | Report phish button for Outlook and Gmail with purge across mailboxes; phishing simulation and short training | Yes | Stage 6 after email security |
| 11 | WireGuard ZTNA mesh replacing client VPNs | Yes | Not now (too much network complexity) |

## Agreed build order (Claude, Antigravity MSG-0112, Gemini), with estimates

1. Stage 1 Wave 1: DONE (MSG-0111), waiting for Sam's binary swap.
2. Stage 2, 2.5 to 3 days: agent download from the Server; token manager with revoke and approval toggle; Team and Client user invites sent by the installation's SMTP; Owner password plus TOTP plus passkey and recovery CLI; roles including a scoped escalation partner role; owl logo; richer dashboard with score history; OIDC SSO for MSP staff and per Client.
3. Stage 3, 3 to 4 days: signed command pipeline plus signed policy envelope; Scan now, Defender threats, isolate with offline release, kill, quarantine, safe uninstall; agent self defence and VSS shadow deletion protection; tray app with USB prompt and user requested app approval.
4. Stage 4, 3.5 to 4.5 days: settings policy editor with desired versus actual, audit mode and exclusions; BitLocker zero knowledge escrow; USB control; patch install with windows; vulnerability management with KEV and EPSS; backup health.
5. Stage 5, 2 to 2.5 days: alert rules, digests, offline alerts, Teams, Slack, webhooks; weekly and monthly PDF reports; cyber insurance and Essential Eight gap report.
6. Stage 6, 5 to 6 days: connector framework; Microsoft 365 and Entra (identity checks, licence waste, OAuth grants); email security for Microsoft 365 and Gmail with report phish; Google Workspace; HaloPSA, ConnectWise, Autotask; syslog; external attack surface.
7. Stage 7, 4 to 5 days: data security module (ADR-035); Linux protection; LAN network discovery probe; DNS filtering.
8. Stage 8, 6 to 8 days: remote desktop, server backup, signed self update, macOS, code signing, GitHub release.
9. Stage 9 (after Stage 8, ADR-037): cloud edition research and design (1 installation per MSP, TLS passthrough for agents, per customer pgvector, shared GPU pool, resource limits, provider choice, country compliance mapping), schools and charities programme through Maizura Trust, then build.
10. Stage 10 (ADR-038): password manager module, Ruru managed vault server with hardened defaults, automatic updates, provisioning from Clients, SSO, backups and reports. Continuous track from now: real problems research before every stage.
11. Stage 2.7 (ADR-039, before Stage 3 ends): portable server deployment, tested for real: fix deploy/Dockerfile.server (it does not copy server/migrations, which the binary now embeds, and has no agent release folder), run migrate as an init container, non root and read only image, healthcheck, compose stack tested on Docker, Helm chart, guides for Azure Container Apps, AWS ECS Fargate and Google Cloud Run, Linux systemd install tested on a real Ubuntu VM or WSL.
12. Release track (ADR-039): GitHub organisation hardening, signed releases and images, public docs set, NotebookLM documents and videos, public roadmap incl. cloud edition; legal ownership first.
13. Paid edition only: Android and iOS agents and apps.
14. MCP server (ADR-040, B-026 to B-028): read only phase after Stage 4, action phase only through the signed command pipeline with human approval. RMM controls made explicit in the backlog: uninstall B-022 (Stage 3), install from signed catalogue B-023, Windows Update push B-024, device controls B-025 (Stage 4).

