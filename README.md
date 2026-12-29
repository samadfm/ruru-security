# Ruru

**Open source, self hosted endpoint defense and remote management for one company at a time. Ruru is not an MSP tool. Built in the open, built with humans in charge.**

Status: early development, not ready for production use. Nothing here is a promise of protection yet. Read the stage table below for what works today and what is still being built.

**What Ruru is.** Ruru is an endpoint protection and device management tool for a single company. You install it for your own company, add your Sites (for example Office or Warehouse), organise computers into Groups, and manage your Devices. Every Site starts with a Default Site that you can rename. It is not a tool for managing many customer companies. The multi company provider features (MSP overview, white label, Home edition) are paused in this version and kept for a future hosted edition.


## Why Ruru exists

Small businesses and the IT providers who look after them are targeted by the same attackers as large companies, but they cannot afford large company tools or a security team. Ruru aims to give them one calm console that manages protection, patching, remote support and a shared password vault, on hardware they own, with source code anyone can inspect.

## Mission and vision

Mission: make strong endpoint security and device management free to inspect, easy to run and fair to pay for. Protection itself is never paywalled.

Vision: a trusted open platform where a 5 person business and a 500 person company both get the same honest security baseline, with clear On and Off controls, per Site and per Group settings, and plain language alerts.

## Who builds it

Ruru was started by Samad Mohiuddin (New Zealand). The ideas, product decisions, priorities and final approvals are human. Every change is reviewed and approved by the product owner before it is published.

AI tools help with the coding work, and we say so openly: Claude (design, review and some code), Antigravity and Nemotron (code and tests) and Gemini (hostile design review). They write and check code under human direction. They do not decide what Ruru is or when it ships. All code goes through the same automated gates as any contribution: tests, static analysis, secret scanning and dependency age rules.

## Where we are

| Stage | What it covers | State |
|---|---|---|
| 1 Server and Windows agent | Console, sign in with passkeys, roles, per customer isolation, enrolment, inventory, policies, Defender management, audit log | Built, being tested on real machines |
| 2 Control | USB control, firewall, web filtering, patching, BitLocker control | Partly built |
| 3 Detect and respond | Telemetry, detection rules, alerts, signed response actions with passkey approval | In progress |
| 4 Remote support and vault | Remote desktop with a self hosted relay, password vault with sharing | In progress |
| 5 Monitoring | Health checks, thresholds, alert noise control, history | Planned |
| 6 Email security, Linux and macOS agents | Connectors, eBPF, signed macOS agent | Planned |
| 7 XDR and AI posture | Cross device correlation, AI risk posture and reports | Early design and first pages |
| 8 Scale | Multi customer provider mode, high availability, external security audit | Planned |

See docs/ROADMAP.md and docs/BACKLOG.md for detail. Dates are goals, not promises.

## Secure by design in an age of AI attacks

Prevention is better than cure. Ruru is designed so that a stolen password, a poisoned file name or a model that says something wrong cannot by itself harm a customer:

1. Agents connect out only, with mutual TLS, and cannot be stopped without a server issued token.
2. Risky actions are signed commands that need a passkey confirmation from a human.
3. Every customer is isolated in the database with forced row level security.
4. The vault is zero knowledge: keys live with users, not on the server.
5. Releases and updates are signed with an offline key.
6. Build gates block weak patterns, leaked secrets and freshly published dependencies.
7. Text from devices (names, processes, files) is treated as untrusted input everywhere, including in AI features.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting, see SECURITY.md. No paid bug bounty is offered. Ruru is designed to make no cloud lookups by default. A full outbound connection audit is planned before the first release.

Limits today: alpha quality, Windows first, tested mainly in a development lab, real world field testing is still ongoing. Reproducible builds and an external audit are goals, not claims.

## Developers wanted

We are openly inviting active developers, testers and security reviewers. Good first areas: Go server and agent, Svelte console, Windows tray app, packaging, documentation, translations, test labs, and hostile code review. Read CONTRIBUTING.md and GOVERNANCE.md, open an issue to introduce yourself, and pick something from docs/BACKLOG.md. Careful reviews are as valuable as new code.
## What Ruru is

A central server you run on your own hardware or cloud VM. Lightweight agents on Windows, Linux, and macOS connect out to the server over mutual TLS. Admins control everything from the server's web console: security policies, scans, patches, USB control, web filtering, firewall rules, and response actions. The agent has no user controls and cannot be stopped or uninstalled without a server issued token.

Ruru does not have its own antivirus engine. On Windows, Ruru manages Microsoft Defender. Ruru does not provide a kernel driver, cloud lookups by default, or email gateway. Every feature is configured by admins and enforced by the agent.

## Editions

1. **Community** — Free, AGPL v3, self hosted. Full protection feature set: Microsoft Defender management, EDR alerts, USB control, web filtering (malware and phishing), host firewall, Windows Update patching, security score, inventory, audit log, MFA with passkeys, OIDC single sign on.
2. **Business** — Paid per device per month. Adds SAML and SCIM, advanced reports and compliance packs, longer data retention, high availability server option, priority support with response time commitments.
3. **Provider (planned, not in this version)** — Paid per device per month with volume tiers. Multi company console, white label branding and client billing exports. These features are paused in this version and kept for a future hosted edition.
4. **Ruru Cloud** — Planned hosted edition managed by the Ruru team. Not yet available.

Protection itself is never paywalled. A free user is never less safe because they did not pay.

## Quick start in 5 minutes (Windows)

### Prerequisites

- Windows 11 or Windows Server 2019 or later
- PowerShell 5.1 or later
- PostgreSQL 16 (official Windows installer, `psql.exe` on PATH)
- Go and Node.js with npm (only if building from source)

### Steps

1. Install PostgreSQL 16 and make sure `psql.exe` is on `PATH`.
2. From the repository root, build the release binaries:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
   ```

3. Open PowerShell as Administrator and install the server:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\packaging\windows\install-server.ps1
   ```

   The script copies binaries, initializes PostgreSQL, creates the Windows service, configures firewall rules, and trusts the local Console CA in the system root store so Chrome, Edge, and Firefox trust `https://localhost:9443` without warnings.

4. Open the local console address printed by the installer (for example `https://localhost:9443`). Complete the setup wizard: create the owner account with a passkey, name the installation, create the first Client.
5. In the console, open your Company, choose Add devices, create an install command for Windows, and run it on a test device as Administrator.

## Screenshots

Placeholders for launch:

- Dashboard with security score gauge and alert summary
- Device page with inventory, posture checks, and protection modules
- Choose protection screen with module toggles and template picker
- Alerts page with plain English descriptions and one recommended action
- Settings page with server addresses, SMTP presets, and SSO configuration

## Feature list (grouped honestly)

### Protection (runs on the device)

| Feature | How it works | Status |
|---------|--------------|--------|
| Antivirus and anti malware | Microsoft Defender managed via WMI and MpCmdRun; real time protection, cloud protection, behaviour monitoring, scheduled scans, signature updates | Released |
| Ransomware shield | Controlled Folder Access with Ruru canary files; alert on first change | Released |
| Ransomware restore | Restore files from canary and backup locations; audit only in this release | Preview (off by default) |
| EDR (endpoint detection) | ETW telemetry, RES events, RDL rules; alerts with plain English descriptions | Phase 2 |
| Response and remediation | Kill process, quarantine file, block hash, isolate device, remove startup entries; signed commands only | Phase 3 |
| USB control | Windows removable storage policies: block all, read only, or allow list by device ID | Released |
| Webcam and microphone watch | Reads Windows privacy usage records; alerts on unfamiliar apps; one click block | Phase 3 |
| Web protection | Local DNS filter (`ruru-dns`) on 127.0.0.53; blocks malware and phishing domains from open threat lists; NRPT catch all; fails open | Phase 4 |
| Family safety | Category blocking, safe search enforcement, time schedules in `ruru-dns`, per Windows user | Phase 4 |
| Home network check | Lists devices on the LAN, alerts on new devices, checks router for risky open services with consent | Phase 4 |
| Vulnerable software detection | Lists outdated apps through Windows package manager and flags ones with known fixes | Phase 4 |
| Data guard | Agent scans user folders for sensitive data with NZ aware recognisers; reports counts and hashes only | Phase 5 |
| AI safe paste | Browser extension warns before sensitive data is pasted into AI chat sites | Phase 5 |
| Ruru helper | Local model through Ollama explains alerts and guides fixes | Phase 5 |
| Email protection | Microsoft Graph and Gmail API connectors; SPF DKIM DMARC verification, link unwrapping, attachment scanning in reduced privilege worker; quarantine in user mailbox | Phase 4 |
| Exploit protection | Posture checks and guided setup for Windows exploit protection settings | Phase 6 |
| Secure banking mode | Opens banking sites in a separate clean browser profile with extensions off | Phase 7 |
| Password vault | Ruru zero-knowledge password vault; hardened defaults, encrypted backups, audit integration | Preview (off by default) |
| Browser extension | Password vault and AI safe paste; published first for Microsoft Edge; managed devices receive it through Edge enterprise policy | Preview (off by default) |
| Application control | Audit mode only; blocks unapproved executables when enabled | Preview (off by default) |
| Software install | Installs only from manifests signed with the offline release key | Preview (off by default) |
| Mac agent enrollment | macOS agent enrollment via PKG or MDM | Beta (off by default) |

### Management (runs on the server)

| Feature | Description | Status |
|---------|-------------|--------|
| Devices | Inventory: hardware, OS, software, users, last seen | Released |
| Add devices | Enrollment tokens and installers (MSI, DEB, RPM, PKG, script) | Released |
| Rules | Policies by company, group, or device; desired state with drift repair | Released |
| Updates and patches | Windows Update Agent API, winget for third party apps, apt/dnf/zypper on Linux; rings, schedules, reboot rules | Phase 2 |
| Actions | Signed remote commands: scan, isolate, kill, quarantine, unblock USB, collect diagnostics | Released to Phase 3 |
| Team | Admin roles (Owner, MSP Admin, Client Admin, Analyst, Viewer), MFA, SSO, two person approval | Released |
| Activity | Immutable audit log with before/after diff for policy and role changes | Released |
| Reports | Monthly PDF per Company and Site; security score trends, patch compliance, alert summary | Phase 3 |
| Vault | Ruru zero-knowledge password manager module with hardened defaults, encrypted backups, audit integration | Phase 5 |

### What Ruru does not do

- No custom antivirus signature engine. Ruru uses Microsoft Defender as its antivirus engine on Windows. We say this plainly and never claim our own detection engine.
- No kernel driver. It needs Microsoft signing and a large team to keep safe. We use user mode Windows features only.
- No cloud lookups by default. Every online feature is opt in.
- No remote shell, no arbitrary script execution, no generic command execution on devices. Signed scripts remain as the way to run code on devices.
- No public sign up. The owner is created in the setup wizard; every other admin is invited.
- No vendor backdoor. There is no project access to any installation.

## Architecture diagram

```mermaid
graph TB
    subgraph Admin["Admin browser"]
        A1[Console Svelte 5]
    end

    subgraph Server["ruru-server (Go)"]
        S1[HTTPS 9443\nConsole API + Web UI]
        S2[mTLS 8443\nAgent gateway]
        S3[PostgreSQL 16\nFORCE RLS]
        S4[Signed command pipeline]
        S5[Release signing\nOffline Ed25519]
    end

    subgraph Agents["ruru-agent (Go)"]
        AG1[Windows\nSYSTEM]
        AG2[Linux\nroot]
        AG3[macOS\nroot]
    end

    A1 -->|HTTPS + Session + CSRF + Origin + Fetch Metadata| S1
    S1 -->|RLS tenant_id| S3
    S1 -->|Ed25519 offline key| S4
    S4 -->|Signed envelope| S2
    S2 -->|mTLS client cert pinned to Console CA| AG1
    S2 -->|mTLS client cert pinned to Console CA| AG2
    S2 -->|mTLS client cert pinned to Console CA| AG3
    AG1 -->|Heartbeat + Reports| S2
    AG2 -->|Heartbeat + Reports| S2
    AG3 -->|Heartbeat + Reports| S2
```

## Security model summary

- **Multi tenancy**: PostgreSQL 16 with `FORCE ROW LEVEL SECURITY` on every tenant table. Policy `ruru_tenant_isolation` enforces `tenant_id = ANY(ruru_tenants())`. Application role `ruru_app` cannot bypass.
- **Admin authentication**: Passkey (WebAuthn) required for every admin. Passwords optional. Argon2id with server side HMAC pepper. Server side sessions with `__Host-` cookie, 12h absolute / 30m idle timeout, `session_version` rotation on sensitive changes. CSRF double submit with exact Origin match and Fetch Metadata.
- **Agent transport**: Mutual TLS 1.3. Client certificate pinned to installation CA with X.509 Name Constraints (critical) limiting DNS to console hostname + `.local` + `localhost` and IP ranges to RFC 1918 + loopback.
- **Signed commands**: Server signs command envelopes with offline Ed25519 key. Agent verifies signature, replay protection (nonce + timestamp), schema, and expiry before execution. Passkey step up required on server for any command that weakens protection or runs code on devices. Signed scripts are the only way to run code on devices; there is no interactive remote shell in this release.
- **Release signing**: Offline Ed25519 keys (root + release roles, TUF style). Agent verifies with pinned public keys compiled into binary. Atomic swap with rollback, health check, canary rollout (1 device per Client).
- **Agent safety**: Agent never executes raw shell commands. If a setting cannot be applied, agent reports the reason and never leaves device unreachable. Isolation always keeps Ruru server addresses reachable. Memory limits via `GOMEMLIMIT` and Windows Job Object.
- **Supply chain**: Minimal dependencies, pinned versions, checksums, `govulncheck`, `osv-scanner`, `gosec`, `staticcheck`, SBOM per release, reproducible builds (`go build -trimpath`).

## Licence

The server, agents, console, and core project code use the GNU Affero General Public License version 3. The posture catalogue uses Apache License 2.0. See `LICENSE` and the licence notices in the posture catalogue.

Paid features live in a separate `ee/` folder under a commercial licence, compiled into Business and Provider builds only. They are unlocked by an offline Ed25519 signed licence file — no phone home check.

## Founder

Created by Samad Mohiuddin, New Zealand.

## Documentation

- [Documentation home](docs/index.md)
- [Install guides](docs/deploy/README.md)
- [Admin guide](docs/admin-guide.md)
- [User guides](docs/user-guide.md)
- [API overview](docs/API.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Governance](GOVERNANCE.md)
- [FAQ](docs/FAQ.md)
- [Changelog](CHANGELOG.md)