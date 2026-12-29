# Ruru Platform: Self Hosted Server and Agents

Owner: Claude. Version 0.1, 2026-12-01. Decision: ADR-021 (Sam). This document replaces the single user, local console model as the primary design.

## 1. What Ruru is now

Ruru is a **self hosted security platform for small and medium businesses**. 1 central **Ruru Server**, installed by the business or its IT provider on their own server or cloud VM, manages lightweight **Ruru Agents** on every Windows, macOS and Linux device.

Everything is controlled by admins from the Server's web console. The agent has no settings and no buttons for the user. A user cannot stop, change or uninstall it.

| Capability | Where it runs |
|---|---|
| Antivirus and anti malware (Defender managed on Windows, ClamAV and YARA X elsewhere) | Agent, controlled by Server policy |
| EDR: detection and response | Agent detects, Server shows alerts, admin or policy responds |
| XDR: correlation across devices, email and network | Server |
| Email security: anti spam, anti phishing, malicious links and attachments | Server, connected to Microsoft 365 and Google Workspace APIs |
| Patch management: OS and third party apps | Agent installs, Server approves and schedules |
| Device inventory: hardware, software, users | Agent reports, Server stores |
| Policies: USB control, web filtering, firewall rules, scans, hardening | Server defines and assigns, Agent enforces |
| Security score per device, group and company | Agent checks, Server scores |
| Data security (Matters.AI style) | Agent discovers, Server reports and alerts |
| AI assistant | Server (local model or opt in API) |
| Password vault — Preview, off by default | Server deploys and manages |
| Browser extension — Preview, off by default; published first for Edge; managed devices via Edge enterprise policy | Agent side for autofill |
| Ransomware restore — Preview, off by default; audit only in this release | Agent |
| Application control — Preview, off by default; audit mode only | Agent |
| Software install — Preview, off by default; only from manifests signed with offline release key | Agent |
| Mac agent enrollment — Beta, off by default; via PKG or MDM | Agent |

## 2. Big picture

```
                    Admin browser
                         |  HTTPS, MFA, roles
                         v
+----------------------------------------------------+
| Ruru Server (self hosted, Docker Compose or 1 binary) |
|  web console (Svelte)   REST API   policy engine     |
|  device registry   alert and XDR correlation         |
|  patch catalogue   email security connectors         |
|  update mirror (TUF)   AI assistant   audit log      |
|  PostgreSQL                                           |
+----------------------------------------------------+
        ^            ^             ^
        | mutual TLS, agent always connects OUT to the Server
        |            |             |
  Ruru Agent    Ruru Agent    Ruru Agent
  Windows       macOS         Linux
```

## 3. Ruru Agent

### 3.1 Goals

* Lightweight: under 60 MB RAM and under 1 percent CPU at idle; single static Go binary per OS plus a small updater.
* Secure: runs as a protected service; no network listener at all; no local UI controls; no generic command execution.
* Autonomous: keeps protecting with its last policy when the Server is unreachable.

### 3.2 Processes

| Process | Runs as | Purpose |
|---|---|---|
| `ruru-agent` | SYSTEM (Windows), root (Linux, macOS) | Telemetry, detection, policy enforcement, command execution from the fixed list |
| `ruru-agent-updater` | SYSTEM or root | Verifies and installs agent updates through TUF; restores the agent if it is removed |
| `ruru-vault-worker`, `ruru-scanner` | Reduced rights | Untrusted file parsing (ADR-008, ADR-010) |
| `ruru-notify` (optional) | Logged in user | Shows read only notices from the admin, for example a USB device was blocked by company policy. No buttons that change anything |

### 3.3 Tamper resistance

* Service cannot be stopped by standard users; stop and uninstall require an **uninstall token** issued by the Server for that device only.
* The updater and agent watch each other and restart each other.
* Binary signature checked every hour (docs/SECURITY.md 5b); any tampering is reported to the Server as a critical alert.
* Local configuration and keys are protected with DPAPI (Windows), the system keychain (macOS) and root only files (Linux); TPM backed keys where available.

## 4. Enrollment: install and connect automatically

1. Admin opens Devices, Add devices, picks a group (for example Accounts team laptops) and OS.
2. Server creates an **enrollment token**: random, tied to that group, expires (default 7 days), limited number of uses, revocable.
3. Server offers a ready installer: MSI for Windows (also for Intune or Group Policy), PKG for macOS, DEB and RPM plus a script for Linux. Each contains only the Server address, the Server CA fingerprint and the enrollment token. No secret keys.
4. On first start the agent creates its own key pair locally (the private key never leaves the device), sends a certificate signing request with the token, and checks the Server certificate against the pinned CA fingerprint.
5. Server verifies the token, issues a device certificate, records the device, and applies the group's policies.
6. From then on the agent connects out to the Server over mutual TLS. It keeps a long lived HTTP/2 stream for instant commands, and reconnects with backoff if the network drops.

A device that is lost or retired is revoked in 1 click; its certificate stops working immediately.

## 5. Policies

* A **policy** is a versioned, signed document with sections: antivirus, EDR rules, USB control, web filtering, firewall rules, patching, hardening, data security, scan schedule.
* Policies are assigned to the whole company, a group or a single device. More specific wins; the console always shows the final effective policy for each device.
* The agent applies the effective policy, reports compliance, and re applies it if someone changes a setting locally.

Examples of user friendly controls in the console:

| Control | Choices |
|---|---|
| USB storage | Allow, Read only, Block, Allow only approved devices (by serial) |
| Web filtering | Block malware and phishing (on by default), block categories (adult, gambling, social media, and more), allow list, block list |
| Firewall | Simple presets (Office, Public Wi Fi, Server) plus custom rules by program, port and address |
| Scans | Quick daily, full weekly, on demand from the console |
| Patching | Rings (Test, Early, Everyone), maintenance windows, deadlines, reboot rules |

## 6. Commands from the Server

The admin can trigger actions on a device from the console: scan now, update definitions, isolate device, kill process, quarantine file, unblock USB device, install a patch, collect diagnostics.

Lessons from incidents where management tools became weapons (docs/INCIDENT_LESSONS.md):

1. **Fixed command list only.** Commands reuse the typed, validated command table in `internal/ipc` (Tier 0, 1, 2). There is no remote shell, no run script, no arbitrary file download and execute. Signed scripts are the only way to run code on devices; there is no interactive remote shell in this release.
2. **Every command is signed** by the Server with a command signing key, and the agent verifies the signature against the key pinned at enrollment. A stolen TLS session alone cannot send commands.
3. **Admin roles**: Owner, Admin, Analyst (read and safe actions), Viewer. Every admin uses MFA (TOTP or passkeys) or company SSO through OpenID Connect.
4. **2 person approval** for any destructive action on more than 5 devices at once (isolate, uninstall, quarantine everywhere), and for policy changes that weaken protection.
5. **Rate limits** on commands per admin and per device.
6. **Full audit log** of every command: who, what, which devices, approved by whom, result.
7. Commands that weaken protection (disable antivirus, add exclusions) need Owner role plus 2 person approval and expire automatically.

## 7. Patch management

| OS | Operating system patches | Third party apps |
|---|---|---|
| Windows | Windows Update Agent API, controlled by Ruru policy (approve, defer, schedule, reboot windows) | Windows Package Manager (winget) catalogue, filtered by Ruru's approved list |
| macOS | `softwareupdate` with Ruru scheduling | Homebrew casks on an approved list (later phase) |
| Linux | apt, dnf or zypper with Ruru scheduling | Distribution packages |

The Server shows missing patches per device, known vulnerabilities (CVE) by software version, approval rings and compliance.

## 8. Ruru Server

| Part | Choice |
|---|---|
| Language | Go, same repository and coding rules |
| Database | PostgreSQL. Events stored in time partitioned tables; old partitions dropped by retention policy |
| Web console | Svelte (the existing `console/` becomes the Server console) |
| Deployment | Docker Compose file and a single Linux binary; runs on a small VM (4 vCPU, 8 GB RAM for about 250 devices as a first target, to be measured) |
| Auth | Local accounts with MFA, or OpenID Connect SSO (Microsoft Entra ID, Google, Authentik, Keycloak) |
| Tenancy | Built in from the start: 1 business is 1 tenant. Multi tenant mode for IT providers is a later switch, with PostgreSQL row level security (ADR-014) |
| Updates | The Server is the TUF update mirror for its agents; the admin approves agent versions by ring |
| Integrations | REST API, webhooks, syslog and CEF export, Prometheus metrics (docs/API.md) |
| Backups | Built in encrypted database backup and documented restore |

## 9. Platform order

| Order | Agent | Notes |
|---|---|---|
| 1 | Windows 10 and 11, Windows Server 2019 and later | Most SMB devices |
| 2 | Linux (Ubuntu, Debian, RHEL family) | eBPF telemetry, ClamAV and YARA X scanning |
| 3 | macOS | Needs an Apple Developer ID for signing and notarisation; full EDR telemetry needs Apple's Endpoint Security entitlement, which Apple must approve |

## 10. What stays from earlier designs

* RES event schema, RDL rules, posture checks, redaction, supply chain rules, TUF updates, AI rules: unchanged.
* `internal/ipc` command table and validation: reused as the Server to agent command table.
* Local console: becomes optional. The device side has only `ruru-notify`; all control is in the Server console.
