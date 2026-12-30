# Ruru Security

**Open source, self hosted endpoint defense and remote management platform: endpoint protection, RMM, remote desktop and a password vault in one web console, running on your own server.**

Status: early development. Ruru Security is not ready for production use yet, and nothing here is a promise of protection. The stage table below shows what works today and what is still being built.

## What Ruru Security does

You run one Ruru server on hardware or a cloud VM that you control. A small agent on each computer connects out to that server over mutual TLS. From the web console you manage protection, patching, remote support, passwords and reporting for all of your devices.

1. Devices: hardware, operating system, software and user inventory, grouped by Site (for example Head Office or Warehouse) and by Group.
2. Protection: manages Microsoft Defender on Windows, with USB control, host firewall, web and DNS filtering, BitLocker control and a security score per device.
3. Patching: Windows updates and third party application updates with schedules, rings and reboot rules.
4. Detection and response: telemetry, detection rules and alerts in plain language, with response actions that are signed and need a passkey confirmation from an administrator.
5. Remote support: built in remote desktop through your own server, with consent prompts and a full audit trail.
6. Password vault: personal and shared vaults with zero knowledge encryption, a password generator, import from browser exports, and sharing between team members.
7. Reports: ready made reports for security, patching and inventory, plus a custom report builder.
8. Audit log: every administrator action is recorded and cannot be edited.

## Screenshots

The console uses a glass look with a light and a dark theme. More screenshots (devices, monitoring, remote desktop, password vault, Windows tray app) are coming with the next release.

| Dark | Light |
|---|---|
| ![Sign in, dark](docs/screens/signin-dark.png) | ![Sign in, light](docs/screens/signin-light.png) |
| ![Console, dark](docs/screens/shell-dark.png) | ![Console, light](docs/screens/shell-light.png) |

## Why Ruru Security exists

Small and medium businesses face the same attackers as large companies but do not have a large security team or budget. Ruru Security gives them one calm console for protection, patching, remote support and passwords, on hardware they own, with source code anyone can read and check.

Mission: make strong endpoint security and device management free to inspect, easy to run and fair to pay for. Protection itself is never paywalled.

## Where we are

| Stage | What it covers | State |
|---|---|---|
| 1 Server and Windows agent | Console, passkey sign in, roles, enrolment, inventory, policies, Defender management, audit log | Built, being tested on real machines |
| 2 Control | USB control, firewall, web filtering, patching, BitLocker | Partly built |
| 3 Detect and respond | Telemetry, detection rules, alerts, signed response actions | In progress |
| 4 Remote support and vault | Remote desktop through the Ruru server, password vault with sharing | In progress |
| 5 Monitoring | Health checks, thresholds, alert noise control, history | Planned |
| 6 Email security, Linux and macOS agents | Mail connectors, Linux agent, macOS agent installed directly from a generated command | Planned |
| 7 XDR and AI posture | Correlation across devices, AI risk posture and reports | Early design |
| 8 Scale | High availability, external security audit | Planned |

See docs/ROADMAP.md and docs/BACKLOG.md for detail. Dates are goals, not promises.

## Secure by design

Ruru Security is built so that a stolen password, a poisoned file name or a wrong answer from an AI model cannot by itself harm your company.

1. Agents connect outbound only, with mutual TLS, and cannot be stopped without a server issued token.
2. Risky actions are signed commands that need passkey confirmation from a human.
3. Data is isolated in PostgreSQL with forced row level security.
4. The vault is zero knowledge: encryption keys stay with users, not on the server.
5. Releases and updates are signed with an offline key.
6. Build gates block weak code patterns, leaked secrets and freshly published dependencies.
7. Text that comes from devices, such as names, processes and files, is treated as untrusted input everywhere, including in AI features.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting, see SECURITY.md. Ruru Security makes no cloud lookups by default, and a full outbound connection audit is planned before the first release.

Limits today: alpha quality, Windows first, tested mainly in a development lab. Reproducible builds and an external audit are goals, not claims.

## Quick start (Windows)

Prerequisites: Windows 11 or Windows Server 2019 or later, PowerShell 5.1 or later, PostgreSQL 16 with psql.exe on PATH, and Go and Node.js with npm if you build from source.

1. Build the release binaries from the repository root:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
   ```

2. Open PowerShell as Administrator and install the server:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\packaging\windows\install-server.ps1
   ```

   The script installs the binaries, prepares PostgreSQL, creates the Windows service, adds firewall rules and trusts the local console certificate authority so your browser opens the console without warnings.

3. Open the console address printed by the installer and complete the setup wizard. You create the owner account with a passkey and name your installation. A Default Site is created for you and can be renamed.
4. In the console, choose Add devices, create an install command for Windows and run it as Administrator on a test computer.

## Architecture

```mermaid
graph TB
    subgraph Admin["Administrator browser"]
        A1[Console, Svelte 5]
    end

    subgraph Server["ruru-server, Go"]
        S1[HTTPS console and API]
        S2[mTLS agent gateway]
        S3[PostgreSQL 16, forced RLS]
        S4[Signed command pipeline]
        S5[Release signing, offline Ed25519]
    end

    subgraph Agents["ruru-agent, Go"]
        AG1[Windows service]
        AG2[Linux, planned]
        AG3[macOS, planned]
    end

    A1 -->|HTTPS, session, CSRF, origin checks| S1
    S1 --> S3
    S1 --> S4
    S4 -->|Signed envelope| S2
    S2 -->|mTLS, pinned certificate authority| AG1
    S2 --> AG2
    S2 --> AG3
    AG1 -->|Heartbeat and reports| S2
```

## Security model summary

1. Isolation: PostgreSQL 16 with FORCE ROW LEVEL SECURITY on every data table. The application role cannot bypass it.
2. Administrator sign in: passkeys (WebAuthn), server side sessions with a host only cookie, absolute and idle timeouts, CSRF protection with exact origin matching.
3. Agent transport: mutual TLS 1.3 with a client certificate pinned to your installation certificate authority.
4. Signed commands: the server signs each command, the agent checks the signature, the installation, the target, the expiry and replay protection before it acts. Passkey step up and a second approver apply to the most sensitive actions.
5. Releases: offline Ed25519 signing keys. The agent verifies updates against pinned public keys, swaps atomically and rolls back on failure.
6. Agent safety: the agent never runs raw shell commands and keeps the Ruru server reachable even when a device is isolated.
7. Supply chain: minimal dependencies, pinned versions, a 7 day dependency cooldown, govulncheck, gosec, staticcheck, secret scanning and an SBOM per release.

## Editions

1. Community: free, AGPL v3, self hosted, with the full protection feature set.
2. Business: planned paid edition per device per month, adding SAML and SCIM, advanced compliance reports, longer retention and a high availability option.
3. Ruru Cloud: planned hosted edition. Not available yet.

Protection is never paywalled. A free user is never less safe because they did not pay.

## Who builds it

Ruru Security was started by Samad Mohiuddin in New Zealand. Product decisions, priorities and final approvals are made by a human, and every change is reviewed before it is published.

AI tools help with the coding work and we say so openly: Claude for design, review and some code, Antigravity and Nemotron for code and tests, and Gemini for hostile design review. They work under human direction and all code passes the same automated gates as any other contribution: tests, static analysis, secret scanning and dependency age rules.

## Developers wanted

We welcome developers, testers and security reviewers. Good areas to start: Go server and agent, Svelte console, Windows tray app, packaging, documentation, translations, test labs and code review. Read CONTRIBUTING.md and GOVERNANCE.md, open an issue to introduce yourself and pick something from docs/BACKLOG.md.

## Licence

The server, agents, console and core code use the GNU Affero General Public License version 3. The posture catalogue uses Apache License 2.0. Paid features live in a separate ee folder under a commercial licence and are unlocked by an offline signed licence file, with no phone home check. See LICENSE and LICENSE-FAQ.md.

## Documentation

1. [Documentation home](docs/index.md)
2. [Install guides](docs/deploy/README.md)
3. [Admin guide](docs/admin-guide.md)
4. [User guides](docs/user-guide.md)
5. [API overview](docs/API.md)
6. [Security policy](SECURITY.md)
7. [Contributing](CONTRIBUTING.md)
8. [Code of conduct](CODE_OF_CONDUCT.md)
9. [Governance](GOVERNANCE.md)
10. [FAQ](docs/FAQ.md)
11. [Changelog](CHANGELOG.md)
