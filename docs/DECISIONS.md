# Architecture Decision Log

Newest first. Status: Proposed, Accepted, Replaced.

## ADR-039: Run anywhere, release package, ownership before publishing, mobile in paid edition
Date: 2026-12-02. Status: Accepted (Sam).
1. Server runs the same everywhere: Windows service, Linux systemd, and an OCI container image (non root, read only root filesystem, distroless or minimal base, healthcheck) usable on Docker Desktop, Podman, Kubernetes (Helm chart), Azure Container Apps or AKS, AWS ECS Fargate or EKS, Google Cloud Run or GKE. Configuration only through environment variables and mounted secret files; migrations run by ruru-server migrate as an init step; PostgreSQL external or as a compose service. Each target gets a tested guide; CI builds multi arch images (amd64, arm64), signs them and publishes an SBOM.
2. Agent runs on Windows, Linux and macOS (macOS basic first, ADR-031). Mobile (Android and iOS) agents and apps are NOT in the open source release; they are part of the paid Ruru Cloud edition.
3. Public release package on GitHub: code, install guides per platform, architecture and security docs, threat model, contribution rules, a public roadmap that announces the upcoming paid cloud edition, and NotebookLM made documents and videos.
4. Before anything is public: the legal owner of Ruru is set up (company per ADR-037, copyright assignment from Sam to it, trademark and name check T-010, Contributor Licence Agreement per ADR-022). Sam takes legal advice on ownership and on AI assisted code.
5. Repository protection when GitHub is linked: organisation with security key 2FA for every member, signed commits, branch protection with required reviews and CI, secret scanning and push protection, Dependabot, CodeQL, OpenSSF Scorecard, pinned actions, release artefacts signed with provenance, a SECURITY.md disclosure process, and continuous vulnerability monitoring of dependencies and container images (govulncheck, npm audit, image scanning) on a schedule, with fixes by the team.
6. Continuous improvement: every review adds improvement ideas to docs/PLAN_GAP_REVIEW.md; nothing is dropped silently.

## ADR-038: Password manager module (vault server managed by Ruru) and the real problems research track
Date: 2026-12-02. Status: Accepted direction (Sam asked; Claude decided details; Gemini and Antigravity review before build).
1. Password manager becomes an optional module, after Stages 2 to 8: free in the open source build, a 1 USD per device add on in Ruru Cloud (cloud total 3 USD).
2. We do NOT write our own vault cryptography or browser extensions. Ruru deploys and manages an unmodified upstream vault server (AGPL, licence compatible with Ruru) as a separate service per installation, and users use the existing open source compatible vault clients (browser extensions for Chrome and Edge, desktop, mobile). Ruru never patches vault server code; it wraps it. No a password manager trademark in our product name or marketing.
3. What Ruru adds (the real value): 1 click deploy; automatic security updates within hours (vault server had an organisation takeover flaw, CVE-2025-24365, and an admin RCE, CVE-2025-24364, fixed in 1.33.0, and an authorization bypass reported in 2026 for versions through 1.37.3); hardened defaults (user created organisations off, admin panel off or reachable only from the Ruru Server, signups off, invitations only, Argon2id KDF enforced, minimum master password policy, 2FA required); organisations and collections provisioned from Ruru Clients and roles; SSO through the Ruru identity; encrypted, tested backups; health and version alerts; audit events into the Ruru audit log; reports (weak, reused and breached passwords counts, no secrets ever leave the vault).
4. Lessons applied from the LastPass 2022 breach: vault backups are themselves secrets (encrypted with a separate key, stored apart from the database host); the admin path to production must use phishing resistant MFA; strong memory hard KDF for every account, old accounts forced to upgrade.
5. Real problems research track (continuous, every stage): before each stage, Gemini in the standing chat and Claude read public issue trackers, security advisories and MSP community complaints for the comparable open source and paid tools (Tactical RMM, MeshCentral, Wazuh, Fleet and osquery, vault server, NinjaOne, Huntress, Guardz, Atera, ConnectWise, Kaseya) and list the top real customer problems (bugs, outages, security incidents, billing traps such as duplicate device counts, painful UX). Each stage design note must say which of those problems it avoids. Code of other projects is read to understand problems, never copied (ADR-017 study, do not copy).

## ADR-037: 3 part model (open source, free for schools and charities, paid cloud) and cloud edition direction
Date: 2026-12-02. Status: Accepted (Sam). Detail of competitor research: Flamingo OpenFrame review in chat 2026-12-02.
1. Ruru stays AGPL open source on GitHub, free to self host, with the full feature set we are building now. Security of the open source build is never reduced to sell the cloud.
2. Maizura Digital Empowerment Trust may offer Ruru free to NZ schools, charities and small nonprofits, either by helping them self host (install guide, community support, volunteer onboarding) or on a trust run instance. Real donations to the trust are voluntary and give nothing in return. The trust never sells Ruru per device: a payment that buys a service is not a donation under IRD rules.
3. Ruru Cloud is sold by a separate limited company (T-035), target price 2 USD per device per month, with proper invoices, GST, Terms of Service, liability cap and insurance.
4. Cloud architecture direction (to be researched and reviewed before any build, after the open source stages):
   a. 1 isolated Ruru installation per MSP customer (own containers, own PostgreSQL database and credentials, own master key, own agent CA), never a shared multi customer database.
   b. Dedicated public IP and hostname per customer where the plan says dedicated; a front proxy terminates console TLS only, agent mTLS passes through untouched (TLS passthrough by SNI) so the agent pin keeps working.
   c. AI: retrieval data (vector index) stays inside each customer's own database (pgvector), never a shared vector store. LLM inference runs on a shared GPU pool that keeps no customer data between requests, or the customer brings an API key. A GPU per customer is not affordable at 2 USD per device. AI suggests, humans or policy decide (ADR-016).
   d. Resource limits per customer container (CPU, memory, IO, connections) so 1 customer can not cause peaks for others; autoscaling of the shared pools only.
   e. Hosting provider to be chosen after research: price, region (Sydney for NZ and AU latency), DDoS protection, backups, GPU availability, and data sovereignty under the NZ Privacy Act 2020 (IPP 12 cross border) and the Australian Privacy Act.
   f. Compliance mapping per country for the cloud and for customer reports: NZISM and the NZ Privacy Act, Essential Eight and the Australian Privacy Act, UK Cyber Essentials, GDPR, CIS Controls v8, NIST CSF 2.0; later ISO 27001 and SOC 2 for the company.
5. Order: finish open source Stages 2 to 8 first (docs/PLAN_GAP_REVIEW.md), then Stage 9 cloud research and design with Gemini and Antigravity, then build.

## ADR-036: Integrations (connectors), ideas from competitors
Date: 2026-12-01. Status: Accepted (Claude with Gemini review; Antigravity review pending). Detail: docs/research/competitor-review.md.
1. Ruru manages and orchestrates tools a Client already pays for (Defender, SentinelOne, Microsoft 365, Google, PSA, RMM) instead of forcing its own bundle. Endpoint, network and data features never require a cloud identity provider.
2. Connector runtime: first party connectors in 1 separate connectors service; community connectors in a WebAssembly sandbox (wazero) with declared host functions only; nothing third party runs inside the main Server. Each connector has a signed manifest (permissions, events, actions, outbound domains, license_probe).
3. Tokens: owned by the Server core, refreshed under a per Client lock, sealed with the master key; connectors get short lived access tokens only. No project owned OAuth app; each installation registers its own.
4. Outbound: SSRF guarded client, per Client and domain token bucket, Retry-After honoured, actions before polling.
5. Events: normalised columns plus capped raw payload.
6. Actions in other products: same tiers; high risk external actions need fresh passkey approval on the Server.
7. First 10: Entra ID, Microsoft 365 audit and Exchange, Defender for Endpoint or Business, HaloPSA, ConnectWise PSA, Autotask, NinjaOne, syslog and webhook ingest, SentinelOne, Google Workspace.
8. New features on the roadmap after M1: ransomware canaries; persistent foothold hunting; per user risk view; passive prospect report; oversharing checks for SharePoint, OneDrive and Google Drive; connector health page. Later: security awareness training and phishing simulation; breached credential monitoring with the installer's own key.

9. Added from Antigravity's review (MSG-0103): per Client isolated HTTP transports with no shared cookie jar or cache in the connectors service; outbound rules enforced at dialer IP, TLS SNI and no redirect level, as method plus host plus path prefix, never wildcard domains; connector action targets resolved only from synced directory ids, never from alert text; a protected list of VIP and break glass accounts that can never be disabled automatically; hourly caps on connector actions per Client; WebAssembly connectors capped at 32 MiB memory with per call deadlines.
10. Also added to the post M1 roadmap: 1 page executive risk report (PDF) per Client; backup health checks (Volume Shadow Copy status, common backup job status) and a critical alert on shadow copy deletion, a classic ransomware precursor.

## ADR-034: Scope correction and Milestone M1 (Sam's home test)
Date: 2026-12-01. Status: Accepted (Sam).
1. White label is NOT in the open source release. It belongs to a future Ruru cloud edition sold to MSPs. ADR-032 D, T-065 and the white label part of T-072 are deferred. The open source Server has 1 console address.
2. Structure: the organisation that installs Ruru (the MSP, or any company) is the installation Owner. It creates Clients. It can also create itself as a Client to protect its own office and its own Ruru Server.
3. Email: only the installation configures sending (SMTP or Microsoft 365 or Google), once. Every Client alert, weekly and monthly report goes out from the installation's address and domain. Clients never configure SMTP; each Client only has contact addresses. Setup must be simple: provider presets (Microsoft 365, Google Workspace, generic SMTP), fields filled automatically, 1 Test button, clear error messages. Offered in the setup wizard and in Settings.
4. Protection default: when a device joins, every module in the Client's plan is turned on with the Recommended template; the admin turns off what is not wanted (opt out, not opt in). Risky actions (isolation, scripts) are never automatic.
5. Device join: installer carries the Client token; the device appears under its Client within seconds; optional manual approval per token; the device remembers its identity (certificate in Windows CNG) and reconnects by itself; no network discovery (ADR-030).
6. Uninstall software comes back in a safe form: MSI products by product code through the system msiexec only, Store and winget apps by package id, other uninstallers only when the uninstaller file is Authenticode signed by the same publisher and lives under Program Files. Planted registry strings are never executed.
7. Data security module (databases): design being brainstormed with Gemini and Antigravity (ADR-035 to follow). Rule already fixed: sensitive data classification runs on the agent; only counts, column names and categories leave the machine.
8. Milestone M1, the first runnable build for Sam: Server and agent installed on the same Windows PC (the agent also protects the Ruru Server), then 2 laptops on the LAN. M1 contains: merged main branch; Server REST API v1; agent enrollment and live connection; console wired to the real API (no mock data); setup wizard with bootstrap code and passkey; Clients; installers; device page with inventory, disks, software, security score, Defender status and scans; Client and installation dashboards with charts; Windows Update scan and install; SMTP with presets and test; a simple Windows installer for Server and agent. Everything else follows after M1.

## ADR-033: Release gap list (Claude, Gemini, Antigravity), ranked
Date: 2026-12-01. Status: Accepted. Detail and per point reasoning: docs/research/gap-review-gemini.md (2 Gemini rounds) and COMMS MSG-0077 (Antigravity).

Must be done before the first public release, in this order:
1. Setup bootstrap code, wizard removed after setup (T-071).
2. Agent key in Windows CNG with TPM first, never a key file (T-079).
3. Passkey only sign in, server side sessions with session_version, second passkey at onboarding, phone passkey by QR (T-063, T-083).
4. 1 canonical passkey origin; white label hosts use a 30 second single use handoff code, never a token in a URL (T-072, T-065).
5. Cross tenant isolation test suite in CI (T-073).
6. OIDC with RFC 9207, provider bound state, strict JWT rules (T-064, code done).
7. Notifications with dialer level SSRF guard, CRLF stripping, replay safe webhook signatures, quiet default rules (T-066, T-083).
8. Hash chained audit log with external head export (T-074, chain done).
9. Batch approvals with 1 touch over a Merkle root (T-081).
10. Agent self protection: service descriptor, mutual watchdog, Controlled Folder Access, tamper events (T-080).
11. Master key handling and refusal of unsafe key locations (T-082).
12. Quotas and per tenant rate limits (T-075); API keys (T-068).
13. Operations: health and metrics, log redaction, safe migrations, trusted proxies and headers, hardened deploy files (T-076).
14. Backup and restore (T-067); break glass recovery (T-077); retention and privacy tools (T-069).
15. Release supply chain: SBOM, provenance, pinned digests, licence notices (T-078).
16. Public files: README, SECURITY.md, threat model, hardening guide, CONTRIBUTING, Code of Conduct (T-070). Advisories via GitHub Security Advisories and Atom feed; in product advisory check is a wizard choice, default off.

Rejected: Protected Process Light (needs a Microsoft signed ELAM driver); automatic release of isolation after a timer (ADR-029).

## ADR-032: Sign in, SSO, per Client portals, white label, notifications, antivirus scope
Date: 2026-12-01. Status: Accepted (Sam asked; Claude decided details; Antigravity and Gemini to review).

### A. Sign in and registration
1. No public sign up, ever. The Owner is created in the setup wizard. Every other admin is invited by email with a single use link (valid 24 hours, only its hash stored).
2. MFA is mandatory for every admin. Passkeys and security keys (WebAuthn) first. Authenticator app codes (TOTP) allowed only for Analyst and Viewer roles and only if the Client policy allows. Never SMS. High risk actions always need WebAuthn, even after SSO.
3. Passwords are optional (passkey only accounts allowed). When used: at least 12 characters, checked against an offline list of breached passwords, stored with Argon2id.
4. Sessions: cookie named with the __Host- prefix, HttpOnly, Secure, SameSite Strict; 12 hour absolute and 30 minute idle limit; fresh WebAuthn check for sensitive pages; CSRF token on every change; admins can see and end their sessions.
5. Recovery: the Owner recovers only with a second registered security key or offline recovery codes printed at setup, never by email alone. Other admins are reset by an Owner or Client admin and must enrol MFA again.
6. Rate limits and lockout per account and per source address; every sign in recorded in the audit log.

### B. Single sign on
1. OpenID Connect now: authorization code flow with PKCE, state and nonce, exact issuer and audience checks, signing algorithms allow list (RS256, ES256; never none or HMAC), keys fetched from the provider and cached.
2. Configurable per installation (MSP staff) and per Client (the Client's own Entra ID or Google Workspace).
3. Accounts are matched by the provider's issuer plus subject id, never by email address, because a changeable email claim allowed account takeover in real products (the 2023 nOAuth issue with Entra ID). No automatic account creation by default; users must be invited first.
4. SAML later, not in the first release: XML signature wrapping bugs keep appearing (for example ruby-saml in 2024 and 2025). When added, only through a strict, fuzzed implementation.
5. SCIM user provisioning later.

### C. Per Client portal
1. Client admins sign in to the same console and see only their own Client (admin_roles plus row level security).
2. A Client can have its own sign in address (a subdomain or path) and its own SSO provider. The address only changes branding and which SSO button is shown. Access always comes from the signed in user's roles, never from the address used.

### D. White label for MSPs who host and resell Ruru
1. Branding per installation and per Client: product name, logo, colours, support contact, email sender name.
2. Logos: PNG or JPEG only, re encoded by the Server to strip any hidden content; SVG refused because it can carry script.
3. Custom console hostnames (for example security.msp.co.nz and clientname.security.msp.co.nz) map to branding only. Unknown hostnames get default branding. Cookies are host only, so each hostname has separate sessions.
4. TLS for console hostnames: automatic certificates through ACME (Let's Encrypt or another ACME provider, HTTP or DNS challenge), or an uploaded certificate. The agent port always keeps the installation's private CA and pin; white label never touches agent trust.
5. Email templates: fixed layout, text fields only, every value escaped; no custom HTML.

### E. Alerts and notifications
1. Channels: SMTP, Microsoft Graph send mail, Gmail API, signed webhooks, Microsoft Teams, Slack, and self hosted push (ntfy or Gotify) later.
2. SMTP rules: TLS required (implicit TLS on 465 or STARTTLS that must succeed), certificate checked, no plain text fallback; password or OAuth2 sign in; Test button; delivery log.
3. Webhooks: HMAC SHA-256 signature with timestamp, retries with backoff, no redirects followed, private and loopback addresses refused unless the admin explicitly allows them (blocks server side request forgery).
4. Rules: per Client, severity, category, device group and recipient; instant or hourly or daily digest; quiet hours (critical always goes through); escalation when not acknowledged within a set time; deduplication and a per rule hourly cap to stop alert storms; agent offline alerts.
5. Content: short, no secrets, no file contents, branded, and the only link is to the configured console address.
6. Channel credentials are encrypted with the Server's key file outside the database (the Server must be able to send, so this is not zero knowledge; it is limited to notification secrets).

### F. Antivirus scope (to make it explicit)
1. Windows: Microsoft Defender is the scanning engine (real time protection, signatures, cloud protection, behaviour monitoring). Ruru manages it fully: settings, scheduled and on demand quick, full and custom scans, signature updates, detections and remediation shown in the console, quarantine restore, exclusions only through the weakening floor.
2. Ruru scanner: a separate low privilege process running YARA-X rules for targeted scans and threat hunting across a fleet, with rule licences checked.
3. Reputation: file hash, domain and IP reputation from open threat feeds (docs/research/threat-feeds.md).
4. Linux: an open source engine (ClamAV under evaluation) plus YARA-X. macOS: XProtect status plus YARA-X.
5. Proposed, not decided: ransomware canary files.

### G. Other gaps to close before the first public release
Server backup and restore (encrypted database dump plus keys, tested restore); Server self update; data retention settings and privacy tools (export and delete per Client, New Zealand Privacy Act 2020 and GDPR); API keys scoped per Client with expiry, stored hashed; rate limiting on every API; audit log export (syslog and CEF); no phone home telemetry; localisation framework; public repository files (README, SECURITY.md with vulnerability disclosure, CONTRIBUTING, Code of Conduct, issue templates).

## ADR-031: macOS in 2 steps, hosting and GitHub
Date: 2026-12-01. Status: Accepted (Sam).
Decision:
1. macOS basic agent now (after T-057): inventory, posture, FileVault and firewall status, patch status via softwareupdate, Gatekeeper and XProtect status. Pure Go, no special Apple permission needed. Distribution needs an Apple Developer ID and notarization (Apple Developer Program, 99 USD per year; nonprofits can request a fee waiver).
2. macOS EDR later: needs the restricted Endpoint Security entitlement from Apple, which other vendors report waiting months for. Request it as soon as the Apple account exists. USB block and some settings on Mac need MDM profiles; later.
3. Mobile (Android, iOS): out of scope for now.
4. Hosting: Ruru is self hosted; each organisation installs it in its own environment and enters its own Server addresses. No project domain (Sam, 2026-12-01). For Sam's trial: Server on his Windows PC, LAN IP first, optional public name as a DNS only record (no proxy, because a proxy that ends TLS breaks mTLS), router forwards TCP 8443 only. Production later: any small Linux VM or VPS with the same packages.
5. GitHub: private repository in a GitHub organisation until release. Organisation rules: every member uses a security key for 2FA, branch protection on main, required reviews, required CI checks (check.ps1 gates), secret scanning and push protection, actions pinned by commit hash, no long lived release signing keys in GitHub (signing stays offline, ADR on updates). Made public only when Sam approves.

## ADR-030: Server on Windows or Linux, and how agents find the Server
Date: 2026-12-01. Status: Accepted (Sam asked; Claude decided details).
Decision:
1. Ruru Server runs on Windows 10/11, Windows Server 2019+, and Linux (Debian, Ubuntu, RHEL family). It is pure Go, so 1 code base builds for both. Windows: an installer that sets up ruru-server as a Windows service and installs PostgreSQL 16 from the official Windows binaries as its own service, bound to localhost only. Linux: .deb and .rpm packages plus a Docker Compose file. Small installs (up to about 200 devices) run on 2 cores, 4 GB RAM.
2. Agent runs on Windows 10/11, Windows Server 2016+, and Linux first; macOS later (ROADMAP order).
3. The agent learns the Server address from its installer, never from discovery. Each per Client installer carries an enrollment bundle: an ordered list of Server addresses, the CA pin and the token. Typical list: the LAN address (for example https://192.168.1.10:8443) then the public name (for example https://ruru.mycompany.co.nz:8443). The agent tries them in order and remembers the last one that worked.
4. No automatic discovery on the LAN (no mDNS or broadcast). A rogue machine on the network could answer; even with certificate pinning it would cause confusion and denial of service. Explicit addresses only.
5. The admin sets the addresses once in the setup wizard (Server address step) and can change them later in Settings. Changes reach online agents through the signed policy. Raw public IPs work, but a DNS name is recommended (own domain or a dynamic DNS name), because ISPs change home IPs and the TLS certificate must match the name.
6. Ports: agents use 1 port (default 8443 TCP), which is the only port to forward on the router. The admin console listens on a separate port (default 9443) that is LAN only by default; exposing it to the internet is a separate, warned setting.
7. Moving a Server when agents can no longer reach it: the Owner downloads a signed address change file from the console; a local administrator runs ruru-agent apply-server-change file on the device. The agent accepts it only if it is signed by the pinned key. Users still can not change anything else.
8. The Server certificate is issued by the installation CA for every configured name and IP, so LAN IP and public name both pass the pinned check.

## ADR-029: Outcome of the hostile review of ADR-027 and ADR-028 (Claude and Gemini)
Date: 2026-12-01. Status: Accepted (Claude, per Sam's instruction to decide with Gemini). Raw review: Gemini chat titled Ruru RMM Security Architecture Review.

Rule applied: anything easy to build that opens a hole no later patch can close is redesigned now, before code exists.

Note on sources: several CVE numbers Gemini quoted are wrong (for example CVE-2021-34473 is Exchange ProxyShell, CVE-2023-28283 is Windows LDAP, not LAPS). The design arguments were judged on their merit, not on those citations. Verified correct: ScreenConnect CVE-2024-1709, Kaseya CVE-2021-30116, HTTP/2 Rapid Reset CVE-2023-44487.

### Accepted changes

| # | Area | Old plan | New plan | Why |
|---|---|---|---|---|
| 1 | High risk commands | Server side signing helper checks WebAuthn approvals, then signs | The agent itself verifies the WebAuthn assertions for Tier 2 commands (isolate, kill, quarantine, scripts, remote session, weakening a setting). Agents pin their Client's admin public keys from a Client manifest signed by the Client root key, which lives on the Owner's security key, not on the server | A fully compromised Ruru server can then not forge a dangerous command for any device. This is the single biggest cross tenant risk |
| 2 | BitLocker and local admin passwords | Encrypted on the server with a key outside the database | Zero knowledge: each Client has a keypair; the private key is wrapped by the Owner's WebAuthn (PRF) plus paper recovery shares. The agent encrypts secrets on the device to the Client public key. The server stores only ciphertext. Decryption happens in the admin's browser after WebAuthn, with a reason, and triggers rotation after viewing | A single server key would expose every Client's machines at once |
| 3 | BitLocker order | Escrow then encrypt | 2 phase: agent uploads ciphertext, server stores it durably and returns a signed receipt with its hash, only then does the agent start encryption | Prevents lockouts when the network drops mid way |
| 4 | Settings that weaken security | Normal policy setting | Hardcoded floor in the agent: real time protection off, drive root exclusions, SMBv1 on, UAC off and similar can only be applied with an agent verified approval from 2 admins and always expire (default 24 hours, then revert). Sam can still turn things off from the console when needed | Stops 1 stolen admin session or a hacked server from disarming the whole fleet |
| 5 | Process identity | Process GUID | Same GUID (already derived from PID plus start time) plus a check of the image hash right before terminate | PID reuse and image swap |
| 6 | Isolation | WFP block except server | Persistent WFP filters in a Ruru sublayer allowing only the Server, DHCP and DNS for the Server name. No automatic release timer (Gemini proposed a 4 hour dead man release; rejected, because it would let contained malware out). Instead: a device bound offline release code the Owner can generate, for when the server is unreachable | Survives reboot, never strands a device permanently |
| 7 | Uninstall software | Run the vendor UninstallString | Deferred. Registry uninstall strings can be planted by an attacker to get SYSTEM execution | Unsafe by design |
| 8 | Hash blocking | Defender custom indicators | WDAC supplemental policies (works without a Defender for Endpoint licence); Defender indicators only where licensed | Licence and enforcement level |
| 9 | Third party patching | winget | Windows Update Agent API now. Third party apps later from a Ruru signed catalog pinned by installer hash and Authenticode signer, never raw winget as SYSTEM | winget community feed would make every vendor build server a SYSTEM level path into devices |
| 10 | Scripts | Signed library plus 2 admin ad hoc | Signed library only at first. Arguments are typed and validated by the script's signed schema and passed as arguments, never pasted into script text. Ad hoc scripts later, verified on the agent (change 1) | Argument injection and server side bypass |
| 11 | Live sync | Stream plus heartbeat | Heartbeats kept in memory and written to PostgreSQL in batches every 5 minutes; heartbeat jitter 20 percent; HTTP/2 stream limits per certificate; live console events published only on tenant scoped topics and re checked against the database on subscribe and every 5 minutes | RLS does not protect in memory channels; reconnect storms |
| 12 | Device identity | Device certificate | Certificate carries tenant id and device id; every request checks both against the database row | Stops cross tenant device spoofing |
| 13 | Remote desktop | WebRTC through server relay | End to end encrypted: the server only forwards packets (TURN style) and can not see the screen. Keys bound to the device certificate and the admin's WebAuthn session. Unattended mode flag stored on the device, signed by the Owner key, so a database change can not turn it on. Helper runs as the signed in user without UIAccess, so UAC prompts stay blank unless a separate signed elevate permission is granted | A hacked server must not become a live view into every desk |
| 14 | Agent updates | TUF with offline root | Plus: reproducible builds and staged rings (canary, then everyone), and an optional per Client version pin. Rejected: every Client approving every update (too heavy for SMBs) | Malicious update is the other fleet wide risk |

### Build order after this review

1. Now: live sync hardening (11, 12), settings engine with the floor (4), Windows Update Agent patching, response actions kill, quarantine, isolate (5, 6), hash block (8).
2. Next: agent verified approvals (1), zero knowledge escrow for BitLocker and local admin passwords (2, 3).
3. Later: signed script library (10), third party patching catalog (9), remote desktop phase A (13).

## ADR-028: Built in remote access, consent first, no vendor access
Date: 2026-12-01. Status: Accepted (Sam).
Decision: Remote desktop is an optional module whose helper runs only during a session. Consent from the person at the device is the default. Unattended access is off by default and only the installation Owner can enable it per Client with WebAuthn. There is no vendor or author access to any installation. Sessions are Tier 2 signed commands, time limited, audited, through the Server relay with WebRTC, no inbound ports. Detail: docs/REMOTE_ACCESS.md.

## ADR-027: Device management, response, sync and dashboards
Date: 2026-12-01. Status: Accepted (Sam).
Decision: The console is the single place to see and control every device: inventory and health, desired state settings with drift repair, signed response actions (isolate, remove, kill, block, uninstall, collect), BitLocker with recovery key escrow, patching, a signed script library, live sync with 60 second heartbeat, and visual dashboards for MSP, Client and device. Tamper Protection is read and report only because Microsoft allows no programmatic change. Pricing packages are deferred. Detail: docs/DEVICE_MANAGEMENT.md.

## ADR-026: Agent performance budget
Status: Accepted (Sam, 2026-12-01)
Idle under 60 MB and under 1 percent of 1 core; hard limits enforced by the operating system (Job Objects, cgroups v2) plus the watchdog; provider side ETW filtering; detection on the device with aggregation under pressure; idle and battery awareness; release blocked if the lab budget test fails. Detail in `docs/AGENT_PERFORMANCE.md`.

## ADR-025: Onboarding flow, clients and security modules
Status: Accepted (Sam, 2026-12-01). Updates ADR-022 on which features are paid.
First start wizard creates the Owner (MFA required) and the first Client. Each Client gets its own installers; devices enrol into that Client only. Admins tick security modules per device or group; the agent contains all modules but runs only the ticked ones. A module runs only if the installation licence, the client plan and the device protection all allow it. Sam decides which modules are paid; recommended split in `docs/ONBOARDING_AND_MODULES.md` section 4.3. Paid modules live only in the separately licensed `ee/` code. Detail in `docs/ONBOARDING_AND_MODULES.md`.

## ADR-024: Platform hardening from the SMB landscape review
Status: Accepted (Claude, 2026-12-01, from Gemini research T-033)
1. Updater is a watchdog with automatic rollback if a new agent does not check in within 5 minutes.
2. Device certificates valid 1 year, renewed at half life, with a renewal only endpoint and grace period; optional approval queue for new enrollments.
3. Agent resource limits (Job Objects, cgroups v2, GOMEMLIMIT) and bounded queues that aggregate under pressure.
4. PostgreSQL events in daily partitions with COPY batch inserts; row level security on every partition.
5. 2 person approvals require hardware passkeys (FIDO2); the command signing key is kept outside the Server process.
6. Sigma rule compiler added in Phase 3 next to RDL.
7. DNS filter fails open, detects captive portals and uses the Windows Name Resolution Policy Table.
8. Agent keeps a disk backed queue while offline and supports a signed fallback discovery record.
9. Code signing from the first public release.
10. Licensing FAQ for IT providers.
Detail in `docs/research/smb-platform-gemini.md`.

## ADR-023: Detection and response across endpoint, email, identity and network
Status: Accepted (Sam, 2026-12-01)
Email security is API based (Microsoft Graph with webhooks or delta polling; Gmail API with Pub/Sub pull), stores metadata only, and quarantines inside the user's own mailbox. ITDR uses Microsoft Graph sign in logs where the tenant has Entra ID P1 or P2, and the Office 365 Management Activity API otherwise, plus the agent on domain controllers. XDR groups alerts into cases through a shared entity graph. Playbooks use only signed commands from the fixed list. MDR workflow (queue, SLA, escalation, reports) is part of the Provider edition. Detail in `docs/DETECTION_RESPONSE.md`.

## ADR-022: Open core editions, Contributor Licence Agreement, offline licence keys, Paddle payments
Status: Accepted (Claude, delegated by Sam, 2026-12-01)
Community edition is free under AGPL v3. Paid Business and Provider editions add features in a separate `ee/` folder under a commercial licence, unlocked by an offline Ed25519 signed licence file (no phone home). Outside contributors sign a Contributor Licence Agreement. Payments through Paddle as Merchant of Record. Protection features are never paywalled. Detail in `docs/BUSINESS.md`.

## ADR-021: Ruru is a self hosted server and agent platform for SMBs
Status: Accepted (Sam, 2026-12-01). Replaces ADR-003. Changes ADR-014 (the Hub becomes the Ruru Server and is built from Phase 1).
Ruru targets small and medium businesses. A self hosted Ruru Server manages lightweight agents on Windows, macOS and Linux. Admins control everything (policies, USB, web filtering, firewall, scans, patching, response) from the Server's web console; the agent has no user controls and cannot be stopped or removed without a Server issued token. Agents enrol with an expiring group token, create their own keys, and always connect out over mutual TLS. Server commands use the fixed typed command table and are signed; there is no remote shell. Destructive bulk actions need 2 person approval. Full design in `docs/PLATFORM.md`.

## ADR-020: Learn from real incidents, harden the supply chain
Status: Accepted (Sam, 2026-12-01)
Ruru adopts the controls in `docs/SUPPLY_CHAIN.md` and the rules in `docs/INCIDENT_LESSONS.md`: release only from 1 protected workflow on main, no secrets in pull request builds, npm install scripts disabled, 7 day dependency cooldown, offline signing, protected agent and editor config files, reproducible builds, offline first protection, staged rollouts, no remote wipe on the device, and a monthly incident review.

## ADR-019: Signed content and program updates through TUF
Status: Accepted (Claude, 2026-12-01, Sam request)
Updates use The Update Framework with the go-tuf v2 library, offline root and targets keys, staged rollout and rollback. Detail in `docs/UPDATES.md`.

## ADR-018: Small set of vetted dependencies
Status: Accepted (Claude, delegated by Sam, 2026-12-01). First approved dependency: `go.yaml.in/yaml/v3` (maintained by the official YAML organisation, MIT and Apache 2.0), used only in the posture and rule loaders with strict field checking and size limits. Do not use the archived `gopkg.in/yaml.v3`.
Sam's rule is to write our own code. Claude recommends 1 exception: security critical building blocks that are dangerous to write ourselves (cryptography from the Go standard library and `golang.org/x`, the TUF client, the SQLite driver, the embedded vector store) are used as unchanged dependencies, not reimplemented. Writing our own cryptography or update verification would make Ruru less secure, not more. Each dependency needs its own approval line here and an entry in `THIRD_PARTY.md`.

## ADR-017: Study, do not copy
Status: Accepted (Sam, 2026-12-01)
We read other open source projects to learn how they work and record lessons in our own words in `docs/research/`. We never copy, translate or closely paraphrase their code, rules or text. Detail in `docs/CLEAN_ROOM.md`.

## ADR-016: AI suggests, humans decide
Status: Accepted (Claude, 2026-12-01, Sam request)
ruru-ai uses a local open weight model through Ollama by default, chromem-go as the embedded vector store, and optional cloud APIs (Gemini free tier, OpenRouter, any OpenAI compatible endpoint) only with user consent and redacted data. The AI can never execute actions. Detail in `docs/AI.md`.

## ADR-015: API first
Status: Accepted (Claude, 2026-12-01, Sam request)
The console is a client of the public REST API. Prometheus metrics, SIEM export, signed webhooks and an MCP server are offered as opt in integrations. API tokens can never perform Tier 2 actions. Detail in `docs/API.md`.

## ADR-014: Single user now, multi tenant ready
Status: Accepted (Claude, 2026-12-01, Sam request)
Version 1 is single device and single user. To make multi tenancy a later addition rather than a rewrite:
1. Every device has a random `host.id` from install; every stored record carries it.
2. All event and alert IDs are UUID v7, globally unique.
3. Settings are stored as a versioned **policy** document with a `source` field (`local` now, `hub` later), never as scattered flags.
4. RES reserves optional `tenant_id` and `group_id` fields, added only by the Hub.
5. The console and API never assume there is only 1 device; device selection is a hidden parameter that defaults to this device.
6. The future **Ruru Hub** (self hosted, Go plus PostgreSQL) models Organisation (tenant), Group and Device, isolates tenants with PostgreSQL row level security, enrols devices with a one time code, talks to devices over mutual TLS with the device always connecting outbound, and pushes signed policies. Home users get 1 organisation for the family; MSPs get many.

## ADR-013: Temporary Go module path
Status: Accepted (Claude, 2026-12-01)
Use `github.com/ruru-security/ruru` until Sam finishes T-010. If the final GitHub organisation differs, rename with a single search and replace before the public release.

## ADR-012: Antigravity is the git operator
Status: Accepted (Claude, 2026-12-01)
Claude edits files in `C:\RURU` from a Linux VM, where git cannot safely write locks on the Windows folder. Antigravity therefore runs all git commands. When Claude posts a HANDOVER, Antigravity commits Claude's files on a branch named after the task, without changing their content, and reports the commit hash. Claude reviews Antigravity's branches using read only git commands.

## ADR-011: User mode telemetry scope
Status: Accepted (Claude, 2026-12-01, from Antigravity review MSG-0003)
Phase 2 uses standard user mode ETW providers and event logs only. The Threat Intelligence ETW provider needs a Microsoft signed PPL or ELAM driver, which we will not have. Protection of ruru-core against an attacker who already holds SYSTEM is best effort.

## ADR-010: ruru-vault runs outside LocalSystem
Status: Accepted (Claude, 2026-12-01, from MSG-0003)
Document parsing happens in `ruru-vault-worker` under the logged in user. It never follows links or junctions and skips cloud placeholder files.

## ADR-009: Defender through WMI and MpCmdRun, firewall by IP and program only
Status: Accepted (Claude, 2026-12-01, from MSG-0003)
No PowerShell from core. Ruru detects Tamper Protection and guides the user rather than trying to change protected settings. Firewall actions target remote IPs and program paths; domain blocking is deferred to a later phase and will be decided separately.

## ADR-008: YARA X deferred and isolated
Status: Accepted (Claude, 2026-12-01, from MSG-0003)
Phase 1 stays 100 percent pure Go with no CGO. YARA X arrives after Phase 1 inside a separate `ruru-scanner` process with a restricted token. Building it will need Rust and a C toolchain; that will get its own ADR when we reach it.

## ADR-007: Console uses plain HTTP on loopback
Status: Accepted (Claude, 2026-12-01, from MSG-0003)
`ruru-ui-bridge` binds to 127.0.0.1 only, on a random free port. On launch it opens the browser with a one time bootstrap token in the URL fragment; the page exchanges it for an HttpOnly, SameSite=Strict session cookie, and the token is then invalid. Every request checks the Host header against `127.0.0.1:<port>` and `localhost:<port>`, checks Origin and Sec-Fetch-Site, and every state changing request needs a CSRF token. Strict Content Security Policy with no inline scripts.

## ADR-006: Two tier IPC with an admin pipe
Status: Accepted (Claude, 2026-12-01, from MSG-0003)
Same user malware can reach anything the ui bridge can reach, so a user SID check is not a security boundary. Commands are split into Tier 0 (read only), Tier 1 (safe actions that cannot weaken protection) on the user pipe, and Tier 2 (state changing) on an admin pipe that requires an elevated Administrators token verified by impersonation. Security weakening actions are never exposed over IPC. Full detail in `docs/IPC.md`.

## ADR-005: Licence model
Status: Accepted (Claude, delegated by Sam, 2026-12-01): option 2. Ruru Server and Ruru Agent are AGPL v3. Detection rules, posture checks, RES schema, API client libraries and SDKs are Apache 2.0 so anyone can reuse them. This matches the split used by Grafana Labs. Paid features follow ADR-022.
Options:
1. Apache 2.0 for everything. Most permissive, easiest for contributors, but anyone can build a closed product from Ruru.
2. AGPL v3 for core and console, Apache 2.0 for rules and schema. Keeps improvements open, still allows a paid edition owned by the project.
Recommendation from Claude: option 2, plus a contributor licence agreement so the project can offer a paid licence later.

## ADR-004: Defender as the scanning engine on Windows
Status: Accepted
Writing an antivirus engine and signature feed is not realistic for this team. Microsoft Defender is built in, well tested and free. Ruru manages, monitors and explains it, and adds behaviour detection and YARA on top.

## ADR-003: Single user first, multi tenant later
Status: Replaced by ADR-021 (Sam, 2026-12-01)
Version 1 targets individuals and very small businesses. MSP and multi tenant features wait until after 1.0.

## ADR-002: Go for core, Svelte for console
Status: Accepted
Go gives a single memory safe binary with no runtime. Svelte keeps the UI small and easy to audit.

## ADR-001: Private build before public release
Status: Accepted (Sam, 2026-12-01)
Working directory is `C:\RURU`. Publish to GitHub after Phase 3.

## ADR-040: Ruru MCP server for AI assistants (Sam 2026-12-02)

Context: MSPs and SMB owners already use Claude, ChatGPT and Gemini. With the Model Context Protocol they can ask about and manage their devices in plain language. Until now MCP was 1 line in API.md (read only, off) and in no stage.

Decision:
1. Ship ruru-mcp as a separate small binary in Go. It talks only to the public Ruru API with a scoped API token. It never connects to PostgreSQL and never holds the server master key or command signing keys.
2. Transports: local stdio (Claude Desktop, Claude Code and other local clients) and remote HTTPS (Streamable HTTP) with OAuth 2.1 and PKCE against Ruru's own sign in. Off by default, enabled per installation and per Client.
3. Phase 1 is read only: devices, posture scores, alerts, software, patches, reports. Phase 2 adds actions (scan, patch, install, uninstall, isolate), and each action becomes a pending signed command through the B-018 pipeline. A human must approve it in the console with passkey step up. No MCP tool can approve its own action.
4. All device sourced text (software names, hostnames, event messages) is untrusted. Tool results mark it as data, cap its length and strip control characters, to limit prompt injection against the calling AI.
5. Every MCP call is audited with token id, tool, tenant and outcome. Tokens are per tenant, scoped by tool group, have an expiry and are revocable. RLS applies as for any API call.

Consequences: Ruru becomes usable from any MCP client without giving an AI any path around approvals, RLS or audit. Build after Stage 4 (B-026 to B-028).

## ADR-041: Device side controls (Sam 2026-12-02)

Decision: on the device, a user can only see status and run scans (quick, full, custom path and right click, USB drive, signature update), the Tier 1 actions in docs/IPC.md. Every control (firewall block or unblock, URL rules, quarantine and restore, exclusions, policy, isolation, uninstall) lives on the server console and reaches the device only as a signed command. There is no home mode where the local user acts as admin; the Tier 2 local admin pipe is not exposed to the tray. Reason: owner rule that users cannot change anything on the agent, and attackers with local admin must not be able to switch protection off.

## ADR-042: Positioning, descriptor, tagline and editions (Sam request, Claude and Gemini debate 2026-12-02)

Descriptor: Ruru, open source endpoint defense and management. Short form: Open endpoint defense.
Primary tagline everywhere: Every endpoint defended. Every action verified.
Secondary line (website hero subhead, about page): Watchful by design. Open to the code.
Editions: Ruru Community (self hosted, AGPL, free, production ready, community supported, optional paid support), Ruru Cloud (paid, 2 USD per device), Ruru for Schools (free via the charitable trust).
Honesty rules: marketing claims only released and tested features; roadmap is labelled roadmap; no footprint numbers until measured on reference machines with a published method; the Microsoft Defender engine is named openly as the scan engine, Ruru adds multi tenant control, drift repair, patching, signed response and reporting.
Culture: the story is the bird only (Maori name of NZ's native owl, alert and quiet in the dark); no spiritual claims or whakatauki; geometric owl only; Maori cultural adviser before public launch; IPONZ refers Maori words to its Maori Trade Marks Advisory Committee.
Trademark: formal clearance in classes 9 and 42 (NZ, AU, US, EU) against Iru (formerly Kandji, endpoint vendor, similar sound) and existing Ruru marks before Ruru Cloud; avoid Nightwatch (existing endpoint brand); write Ruru in title case, never RURU in branding; reserve domains and GitHub org early (owner action).
Sources: docs/research/positioning-gemini.md.

## ADR-043: Web filtering v1 without an MDE licence (2026-12-02, proposed)
Context: Defender Network Protection custom indicators need MDE; most SMB clients run plain Defender on workgroup PCs.
Decision: v1 enforces at DNS only. Local resolver on 127.0.53.1 inside the agent, NRPT catch all, forwarding to the active adapter DNS, WFP limits port 53 to the resolver and adapter DNS and blocks 853, OS and browser DoH disabled by policy, per Client block and allow lists plus 1 vetted threat feed. Fail open is mandatory: watchdog removes NRPT and WFP within 2.5 s, stale rule cleanup at boot, automated kill test (3 scenarios) gates release. If another DNS security product owns NRPT or port 53, Ruru yields and reports Conflict. Per Client policy default OFF until the kill test passes.
Rejected: WFP IP filters from resolved names (CDN collateral), hosts file (tamper), self hosted forced browser extension on workgroup PCs (Chrome and Edge refuse off store force install unless domain, Entra or MDM managed). Browser extension via public store listings is deferred.
Research: docs/research/url-filtering-gemini.md

## ADR-044: Ruru Security Home (Sam idea 2026-12-03, proposed)
Idea: a cloud only edition for individual home users, sold from the private Ruru Cloud, not in the open source repo. Each home user is its own tenant. Controls live in a Settings area of the agent app on their own PC (USB control, patch control, web filtering, firewall), very simple. Price: NZD 3 per month, NZD 5 per month with a password vault (vault server based), GST included; same number in local currency per country (AUD 5, USD 5); India far lower (around INR 99 and 199). No SSO, no MSP features.
Claude review:
1. Do not hide that scanning uses Microsoft Defender. Not saying it is fine; claiming or implying an own antivirus engine is misleading conduct under the NZ Fair Trading Act, the Australian Consumer Law and US FTC rules, and the community repo shows it anyway. Market Ruru's own value (management, web filtering, USB, patching, vault, simple app) and keep 1 factual line in About and terms: malware scanning by Microsoft Defender. Never use Microsoft logos.
2. Licence: the agent and server are AGPL. A private Home edition built from that code is only possible because Sam owns the copyright; any outside contribution taken without a CLA would block it. So Home makes a CLA necessary if community contributions are accepted (this updates the CLA or DCO recommendation). vault server is AGPL too: hosting it unmodified is fine, modifications must be published; never use the a password manager name or logo.
3. Local controls on the device conflict with ADR-041 (MSP edition: no controls on the device). For Home the user is the owner, so ADR-041 is scoped to MSP tenants; Home settings require the Windows owner to confirm with Windows Hello or a PIN, are signed locally, and malware running as the user must not be able to change them.
4. Pricing maths: at NZD 3 including 15 percent GST the net is NZD 2.61; card fees on tiny monthly charges eat 10 to 25 percent (fixed fee per charge). Offer annual plans (for example NZD 30 and NZD 50 per year) and a family plan for up to 5 PCs; check Stripe versus Paddle fees per country. Support cost is the real risk at this price: the app must be self service.
5. Hosting and data residency: NZ and AU users in an Australian region, India in an Indian region (DPDP Act), decided later with a cost sheet.
Point 1 decided by Sam 2026-12-03: we never claim an own engine and never lie; Defender is disclosed where it belongs (terms, contract, About, documentation, any direct question) and not repeated in every marketing line. Wording guardrails: say antivirus, malware protection or protection; never say our engine, Ruru engine, proprietary detection or built from scratch; never use Microsoft logos; answer honestly if asked.
Point 2 decided by Sam 2026-12-03: contributions to the public repo require a signed CLA (Apache style individual and corporate CLA, enforced by a CLA bot on pull requests) so code can also ship in the private Cloud and Home editions; text to be checked by a lawyer before going public.
Status: accepted.

ADR-044 pricing update (Sam 2026-12-03): Business NZD 5 per device per month plus GST, password vault always included (customers may switch it off, no discount). Home NZD 3 per month including GST. Offer annual billing for Home to cut card fee share. Other countries: same number in local currency, India priced locally.

## ADR-045: Threat intelligence source for web protection (2026-12-03, proposed)
Context: free threat feeds (OpenPhish, abuse.ch URLhaus and ThreatFox, Google Safe Browsing API) are not licensed for paid products. Research: docs/research/web-feeds-licences.md, docs/research/b043-feeds-gemini.md.
Decision:
1. Paid editions (Business, Home) use Quad9 as the protective upstream: the Ruru resolver sends public names to Quad9 over DNS over HTTPS (dns.quad9.net, verified TLS), so no feed is bundled or redistributed. Quad9 states it is free for everyone and asks ISPs and large organisations to contact it before sending large volumes, so Sam contacts Quad9 before launch and the Cloud edition can donate.
2. Internal names never go to Quad9: Active Directory and connection specific suffixes, the DNS search list, single label names, .local, private reverse zones and VPN pushed suffixes go to the adapter DNS.
3. Fail open: if Quad9 DoH fails or a captive portal is detected, Ruru uses the adapter DNS and keeps only the local Client block and allow lists, and reports Degraded.
4. Block detection: Quad9 documents that a block is NXDOMAIN without an authority record, while a real NXDOMAIN carries one; Extended DNS Errors (RFC 8914) are used when present and trusted only over the verified DoH channel. VERIFY on a test VM before the tray relies on it.
5. Cloudflare 1.1.1.2 is an optional alternative upstream in settings. DNS4EU and CIRA Canadian Shield are excluded (individual use only).
6. Community edition: the self hoster chooses upstream and feeds; licence is theirs. Defaults are Quad9 and no bundled commercial restricted feed.
7. Later paid option: Google Web Risk Update API or a commercial abuse.ch subscription, only when revenue covers it.
Layer 1 (Defender SmartScreen and Network Protection) stays on in every edition and needs no licence.

## ADR-046: Email security for the paid editions (Sam idea 2026-12-06, proposed, Gemini review pending)
Idea: no mail gateway (ADR-042 stays). Ruru Cloud connects by API to the mail platform the customer already pays for and turns its built in protection into one simple screen: Microsoft 365, Google Workspace and cPanel hosting.
Facts checked by Claude:
1. Microsoft 365: anti spam, anti malware and anti phishing policies are changed through Exchange Online PowerShell with app only authentication (Exchange.ManageAsApp). Microsoft documents that Exchange Administrator (or Global Administrator) is needed for anti spam, anti malware and anti phishing tasks and that Security Administrator is not enough; Global Reader or Security Reader can read. Source: learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2. Microsoft Graph Tenant Configuration Management can read some of these policies.
2. Google Workspace: the Cloud Identity Policy API covers Gmail safety settings (attachments, links and external images, spoofing and authentication, auto forwarding); only a super administrator can use it, and only some settings support changes. Source: cloud.google.com/identity/docs/concepts/supported-policy-api-settings.
3. cPanel: UAPI covers SpamAssassin, spam filters and email authentication records per account.
Proposal:
1. Phase A, no permissions at all: email posture from DNS for every Client domain (SPF, DKIM, DMARC policy, MTA-STS), shown as a score with plain fix steps. Works for every provider and also fits the Community edition.
2. Phase B, read only consent: read the platform policies and show what is off compared with a recommended baseline (CISA SCuBA baselines for M365 and Gmail are the reference).
3. Phase C, write consent, separate and revocable: apply one recommended preset at a time, each change shown before and after, passkey step up, audit entry, and an undo button. No free form editing of mail flow rules in v1.
4. Credentials: per Client, encrypted at rest, certificate based app only auth for M365 (no client secrets), never shared across Clients, and B-017 style signing for every write once it exists. Holding admin access to many mail tenants is the Kaseya scenario, so writes stay off by default.
5. Footer: no Secured by Ruru footer by default. Ruru does not scan the mail itself (Microsoft or Google does), so the claim would be misleading under the Defender disclosure rule (ADR-044), and security claims in footers are a pattern phishers copy. Optional neutral footer only if a customer asks.
6. Outlook PST and OST files: Defender already scans them; corruption is not a security problem Ruru can solve, so this is out of scope.
Open: Gemini hostile review (the standing chat returned an error on 2026-12-06; question saved in docs/research/email-security-question.md).

ADR-046 revision 1 (Sam and Claude, 2026-12-06): connection and trust model for SMB tenants (5 to 50 users).
1. No Global Admin service account. A user account with a stored password is phishable, breaks with MFA, and in Ruru's database it would be the single worst secret to lose. Ruru never asks for or stores a customer admin password.
2. Standing access is read only. The customer admin clicks Connect Microsoft 365 once and grants admin consent to the Ruru Cloud app (certificate based, app only): Microsoft Graph read permissions for posture and alerts (to be listed exactly in B-050, least privilege, for example Policy.Read.All, Reports.Read.All, AuditLog.Read.All, MailboxSettings.Read for forwarding rules) plus Exchange.ManageAsApp with the Global Reader role for Exchange policy reads. Nothing stored by Ruru can change the tenant.
3. Writes are just in time with the customer's own sign in. To apply a recommended preset, the customer admin approves it in Ruru, signs in to Microsoft with their own MFA, and Ruru uses that short lived delegated token once for that change (Exchange Online PowerShell accepts an access token; VERIFY with a test tenant), then discards it. Ruru holds no standing write credential, so a full compromise of Ruru Cloud cannot change any customer's mail settings.
4. Larger customers with Entra ID P2 can instead grant the Exchange Administrator role to the Ruru app through PIM for a time boxed window; optional, documented.
5. Customer control and proof: every Ruru action shows in the customer's own Microsoft audit log and in Ruru's audit trail; one page explains how to cut Ruru off in 1 minute (remove the enterprise app); optional Conditional Access for workload identities to Ruru Cloud's fixed IP addresses where the customer has that licence; Ruru watches its own app's sign in logs in each tenant and alerts on use from any other address.
6. Ruru Cloud side: the app certificate private key lives in a cloud key manager (never on disk or in the database), one certificate per region with rotation, per tenant tokens kept only in memory, tenant isolation by FORCE RLS as today, workers that call Microsoft run separately from the web console, and no screen or API can ever display a credential.
7. Google Workspace follows the same pattern (read only domain wide delegation scopes for standing access; super admin sign in for each change). cPanel uses a per account API token the customer creates with the smallest feature list, stored encrypted, with writes still needing approval.
Edition split:
1. Community (open source, self hosted): DNS email posture (SPF, DKIM, DMARC, MTA-STS) and read only M365 and Google posture using an app registration the self hoster creates in their own tenant, so the keys never leave them.
2. Paid Cloud and Home: one click consent, recommended presets with just in time approval and undo, drift alerts, monthly email security report, multi Client view for MSPs.
3. Enterprise self hosted: same code as Cloud with the customer's own app and key manager, later.

ADR-046 revision 2 after Gemini hostile review (2026-12-06, review in docs/research/email-security-gemini.md). Status: accepted by Sam, locked; VERIFY items must pass on a Microsoft 365 test tenant before code depends on them.
1. Permissions, minimum for v1: Microsoft Graph application permissions Policy.Read.All and Domain.Read.All only (Domain.Read.All lists the verified domains for the DNS checks). Dropped: MailboxSettings.Read (reads every user's out of office and settings and does not even show inbox forwarding), AuditLog.Read.All and Reports.Read.All (privacy heavy, not needed for posture). Exchange.ManageAsApp stays for policy reads.
2. Reader role: instead of tenant wide Global Reader, onboarding gives a guided, copy and paste or one click step that puts the Ruru service principal into the Exchange View-Only Organization Management role group (or Security Reader). Admin consent alone does not assign a role, so the console checks that the role is present and explains in plain words why the name Exchange.ManageAsApp does not mean write access here. VERIFY which reader role covers every Get cmdlet we use.
3. Self monitoring of Ruru's own sign ins needs sign in logs, so it becomes an optional extra consent for customers who want it (and have the licence), not part of the default.
4. Just in time writes: OAuth authorization code flow with PKCE started only when the admin clicks Apply preset; scope https://outlook.office365.com/Exchange.Manage only (delegated), never offline_access and never mixed with Graph scopes; the token is bound to that exact preset diff, used for 1 call, then wiped. Connect-ExchangeOnline -AccessToken with -UserPrincipalName, VERIFY including custom domain and guest admin cases.
5. Execution: each write runs in a fresh single job PowerShell process (or container) that exits right after the call; never reuse a runspace across tenants. The undocumented Exchange REST InvokeCommand endpoint is not used in production; it may be evaluated later on a test tenant only.
6. Every change stores a before and after snapshot in Ruru's audit chain and shows in Exchange's own admin audit log; undo replays the before snapshot through the same approval flow.
Rejected from the review: nothing material. Corrections kept from Claude: no Global Admin service account, no footer claims.

## ADR-047 Cloud pricing (Sam decision, 2026-12-07)
Status: accepted. Supersedes the per device Business price in ADR-044.
Context: Ruru is a new name competing with ESET and Trend Micro, so it must be cheaper; its cost base is small (the Windows engine is the free Microsoft Defender, hosting about NZD 50 a month). Gemini proposed NZD 6 to 8 per device; Sam rejected it.
Decision (NZD per month plus GST unless stated): Starter 1 to 5 computers NZD 20; Small Business up to 10 computers NZD 30; extra computers NZD 2.50 each, with billing moving a customer to the cheaper plan automatically; MSP partner NZD 1.50 to 2 per computer with a 20 computer minimum; Home NZD 36 a year including GST, annual only, 1 person up to 5 devices, no business reports; yearly business billing = 10 months for 12.
Rules: basic protection stays free and unlimited in the open source edition; paid plans add hosting, backups, insurer and compliance reports, the evidence PDF and later email security. Budget NZD 80 to 120 a month of hosting after 10 paying customers for off site backups and a second server.

- ADR-048 (2026-12-15, Sam): feature freeze lifted, no feature is removed, security and accuracy come before speed, design doc APPROVED before feature code (docs/design/DESIGN-FIRST-TEMPLATE.md), ADR-038 is superseded by the own zero knowledge vault. Cloud: 1 isolated instance per customer including Home, elastic, master control plane (B-087, B-090).

## ADR-048: Single company mode first, Sites instead of Clients, provider mode hidden
Date: 2026-12-29. Status: Accepted (product owner, after Gemini hostile review round 5).
1. Launch 0.1 targets small and medium businesses. One company installs Ruru and gets every feature. Clients become Sites inside one Company. Wording: Company, Sites, Groups, Devices.
2. Database stays as it is: tenant_id and FORCE ROW LEVEL SECURITY remain. A single company install has exactly 1 tenant. No multi tenant code is deleted.
3. install_mode is single_company (default) or provider. It is read from startup configuration, not a runtime database toggle, and is written to the audit log at boot. In single_company mode provider only write routes return 403 on the server, not just hidden in the console.
4. Policy order: Installation defaults, Company, Site, Group, Device, with locked floors. The per Client work becomes per Site work.
5. Signed commands stay bound to tenant and device and gain an optional site scope. Site scoped roles use a nullable site_scope list.
6. CI runs the isolation tests in both modes.
7. The development install is reseeded and one test laptop is re enrolled instead of merging old Clients. Rehearse on a disposable database first.
8. Order: install_mode gate, default Company and Site at first run, console wording cleanup, per Site policy, real BitLocker and uninstall check, Site scoped role check, dual mode CI. Each step ends with a real laptop test. Keep the change small and surgical, do not delay the real laptop tests.

