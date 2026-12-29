# Changelog

All notable changes to Ruru are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial public release preparation
- Complete documentation suite for GitHub launch

## [0.1.0] - 2026-12-10

### Added
- **Server**: Self hosted Ruru Server (Go) with PostgreSQL 16 backend
  - Multi tenant architecture with `FORCE ROW LEVEL SECURITY` on every tenant table
  - Admin authentication: Passkey (WebAuthn) required, Argon2id + HMAC pepper for passwords
  - Server side sessions with `__Host-` cookie, 12h absolute / 30m idle, `session_version` rotation
  - CSRF protection: Double submit, exact Origin match, Fetch Metadata headers
  - OIDC single sign on (Microsoft Entra ID, Google Workspace, Authentik, Keycloak)
  - SMTP with provider presets (Microsoft 365, Google Workspace, Gmail, Other) and test button
  - Audit log: Immutable, per tenant, before/after diff for policy/role changes
  - Health exemptions with expiry and score impact, Owner step up required
  - Client sites for physical location context
  - Server address management with CA reissue and reachability test

- **Agent (Windows)**: Lightweight agent running as SYSTEM
  - Microsoft Defender management via WMI and MpCmdRun (no PowerShell)
  - Real time protection, cloud protection, behaviour monitoring, network protection
  - Controlled Folder Access with Ruru canary files
  - ASR rules management
  - Scheduled and on demand scans (quick, full, custom)
  - Signature update management
  - Threat detection, quarantine, restore
  - Posture checks from YAML catalogue (security score out of 100)
  - Inventory: Hardware, software, users, disks, network, services, startup
  - Windows Update Agent API for patching
  - winget for third party app patching (curated list)
  - USB control: Block all, read only, allow list by device ID
  - Firewall management: Profiles, rules by program/port/address
  - Signed command execution: isolate, kill, quarantine, firewall block, run posture check
  - Mutual TLS 1.3 to server (port 8443), certificate pinned to Console CA
  - TPM 2.0 backed identity keys (CNG KSP, non exportable)
  - Automatic enrolment via short lived token
  - Watchdog: service recovery, binary signature verification hourly

- **Agent (Linux)**: Lightweight agent running as root
  - Posture checks from YAML catalogue
  - Inventory: Hardware, software (apt/dnf/rpm), users, disks, network, services
  - Patch management: apt, dnf, zypper with rings and schedules
  - ClamAV + YARA X scanning (planned)
  - eBPF telemetry for EDR (planned)
  - Firewall: nftables/iptables management
  - Web protection: Local DNS filter on 127.0.0.53 (planned)
  - Signed command execution
  - Mutual TLS 1.3, certificate pinned to Console CA
  - Identity keys in 0600 file (TPM 2.0 support planned)

- **Agent Updater**: Atomic signed updates with rollback
  - Offline Ed25519 signing (root + release keys, TUF style)
  - Pinned public keys compiled into agent binary
  - Manifest with SHA-256 of each artifact
  - Atomic swap with `.prev` backup
  - Health check after swap, automatic rollback on failure
  - Canary rollout: 1 device per Client, soak time, pause on failure
  - Quarantine failed releases per device and installation wide

- **Console (Svelte 5 + TypeScript)**: Single page application served by server
  - Pages: Dashboard, Alerts, Protection, Data, Devices, Settings, Team
  - All API calls through `console/src/lib/api.ts`
  - Components only from `console/src/lib/ui`
  - InfoTip on every setting, light/dark mode, AA contrast
  - Setup wizard: Owner creation (passkey required), first Client
  - Device management: Add devices, groups, bulk actions
  - Choose protection: Module toggles with templates (Recommended, Strict, Custom)
  - Policy editor with effective policy view
  - Alerts with plain English, one recommended action
  - Server addresses with Test reachability
  - Admin roles: Owner, MSP Admin, Client Admin, Analyst, Viewer
  - Two person approval for bulk destructive actions
  - Passkey step up for sensitive operations

- **Security**:
  - Threat model (STRIDE) with mitigations and tests
  - Signed command pipeline (Ed25519 offline key, replay protection, schema validation)
  - Release signing (offline keys, TUF style, reproducible builds)
  - Supply chain: Minimal deps, pinned versions, `govulncheck`, `osv-scanner`, SBOM
  - Cross tenant isolation tests in CI
  - Fuzzing for parsers (IPC, RES, RDL, YAML, update metadata)

- **Deployment**:
  - Windows installer (`install-server.ps1`): Service, PostgreSQL bootstrap, firewall, CA trust
  - Linux installer (`install-server.sh`): systemd, PostgreSQL 16 (PGDG on Debian), dedicated user
  - Deploy guides: Office NAT, Azure VM, Linux VPS, Home lab, Reverse proxy
  - Agent install: Windows (PowerShell/MSI), Linux (curl/DEB/RPM), macOS (PKG - planned)

- **Documentation**:
  - Architecture, threat model, security design, platform, device management
  - Detection and response (email, ITDR, XDR, MDR)
  - Onboarding, modules, entitlements, UX standard
  - API reference, business model, decisions log
  - Admin guide, user guides (Client, Home), FAQ

### Changed
- N/A (initial release)

### Fixed
- N/A (initial release)

### Security
- All security sensitive paths have tests proving attacks fail
- No known vulnerabilities at release

---

## Versioning Scheme

- **Major** (X.0.0): Breaking changes to API, database schema, or agent protocol
- **Minor** (0.X.0): New features, backwards compatible
- **Patch** (0.0.X): Bug fixes, security fixes, backwards compatible

## Release Types

- **Stable**: Production ready, full testing passed
- **Beta**: Feature complete, testing in progress (e.g., `0.2.0-beta.1`)
- **Alpha**: Early development, not for production (e.g., `0.1.0-alpha.1`)

## Support Policy

| Version | Support |
|---------|---------|
| Latest stable | Full support (features, fixes, security) |
| Previous stable | Security fixes only (90 days) |
| Older | No support |

## Upgrade Notes

Always read the release notes before upgrading. Check for:
- Database migrations (run automatically on server start)
- Config file changes (documented in release notes)
- Agent update approval required in console
- Breaking changes (major versions only)

## Links

- [GitHub Releases](https://github.com/ruru-security/ruru/releases)
- [Security Advisories](https://github.com/ruru-security/ruru/security/advisories)
- [Documentation](docs/index.md)