# Ruru Architecture

Version: 1.0, 2026-12-09. Changes need a new entry in `DECISIONS.md`.

## 1. High level view

```
+--------------------------------------------------------------+
|                    Management Console (Svelte)               |
|  Served by ruru-server on port 9443 (TLS, LAN or localhost) |
+------------------------+-------------------------------------+
                         |
              HTTPS + Session Cookie + CSRF
                         v
+--------------------------------------------------------------+
|                        ruru-server                            |
|  - PostgreSQL 16 with FORCE ROW LEVEL SECURITY               |
|  - Multi-tenant: Installation (MSP) + Clients                |
|  - Web console API: /api/v1/* (port 9443)                    |
|  - Agent mTLS gateway: /agent/v1/* (port 8443)               |
|  - Signed command pipeline for agent actions                 |
|  - Release signing with offline Ed25519 keys                 |
+------------------------+-------------------------------------+
                         |
              mTLS (client cert pinned to Console CA)
                         v
+--------------------------------------------------------------+
|                      ruru-agent (Windows/Linux)              |
|  - Runs as SYSTEM/root service with memory limits            |
|  - Enrolls via short-lived installation token                |
|  - Periodic heartbeat + posture + inventory reports          |
|  - Executes signed commands from server (never raw shell)    |
|  - Manages Defender via WMI/MpCmdRun (Windows)               |
|  - Local SQLite store for events and state                   |
+--------------------------------------------------------------+
```

## 2. Component architecture

### ruru-server (cmd/ruru-server)

Single Go binary serving two TLS endpoints:

| Port | Purpose | Auth |
|------|---------|------|
| 9443 | Web console + admin API (`/api/v1/*`) | Session cookie, passkey/WebAuthn MFA, CSRF token, Origin check, Fetch Metadata |
| 8443 | Agent gateway (`/agent/v1/*`) | Mutual TLS, client certificate verified against pinned Console CA |

**Key internal packages:**

- `internal/server/auth` — Admin authentication, invite-only onboarding, passkey-only MFA, server-side sessions with `session_version` binding, CSRF protection, MSP vs Client route isolation
- `internal/server/api` — REST API v1: Clients, Devices, Policies, Alerts, Detections, Posture, Inventory, Patches, OIDC settings, SMTP, Audit, Health exemptions, Client sites
- `internal/server/agentapi` — Agent-facing endpoints: Install bundle, Policy, Heartbeat, Report, Downloads, Commands (signed)
- `internal/server/enroll` — Agent enrollment via short-lived tokens, Console CA management with X.509 name constraints
- `internal/server/sync` — Multi-server heartbeat sync for future HA (ADR-030)
- `internal/server/setup` — One-time bootstrap with single-use code, irreversible `setup_done` lock
- `internal/server/masterkey` — 256-bit master key outside DataDir, derives subkeys for password pepper, recovery pepper, TOTP seal, CA seal
- `internal/server/mail` — SMTP with mandatory TLS, provider presets, test delivery, weekly/monthly reports
- `internal/server/oidc` — OIDC/Entra/Google SSO for installation and per-Client, step-up required for changes
- `internal/server/sanitize` — Header and path sanitization for audit safety

### ruru-agent (cmd/ruru-agent)

Lightweight endpoint agent running as SYSTEM (Windows) or root (Linux):

**Modules (internal/agent/modules):**
- `defender_module` — Queries and configures Microsoft Defender via WMI (COM) and MpCmdRun.exe; never uses PowerShell
- `posture_module` — Runs posture checks from YAML catalogue, reports score and findings
- `inventory` — Collects software, hardware, network, services, startup items
- `vault` — Scans user folders for sensitive data (cards, IDs, keys) using recognisers with checksums; never stores sensitive values
- `actions` — Executes signed commands: firewall rules, process kill, quarantine via Defender

**Key internal packages:**
- `internal/agent/enroll` — mTLS enrollment, certificate rotation on interface change, CA pin verification
- `internal/agent/state` — Persistent agent identity (ECDSA P-256, TPM-backed on Windows), enrollment state
- `internal/agent/identity` — Hardware-backed key storage (CNG TPM 2.0 KSP on Windows, file with 0600 on Linux)
- `internal/agent/settings` — Signed policy floor enforcement, module enable/disable, firewall defaults
- `internal/agent/report` — Builds periodic JSON reports (heartbeat, posture, inventory, detections)

### ruru-agent-updater (cmd/ruru-agent-updater)

- Verifies Ed25519 signature + SHA-256 of release bundles using pinned keys
- Atomic swap with `.prev` backup, health check, automatic rollback on failure
- Release metadata stored server-side, offered via `/agent/v1/policy`
- Quarantines failed releases per-device and installation-wide (canary rule)

### ruru-tray (cmd/ruru-tray)

- Read-only system tray indicator for end users
- Shows agent status, posture score, last check-in
- No administrative capabilities

### ruru-console (console/)

Svelte 5 single-page application, built to static files and embedded in ruru-server:
- Pages: Home (score), Alerts, Protection, Data, Devices, Settings, Team
- All API calls through `console/src/lib/api.ts`
- Components only from `console/src/lib/ui`
- InfoTip on every setting, light/dark mode, AA contrast

### ruru-server database (server/migrations)

PostgreSQL 16 with strict multi-tenant isolation:

- Every tenant table has `tenant_id` and `FORCE ROW LEVEL SECURITY`
- Policy `ruru_tenant_isolation` enforces `tenant_id = ANY(ruru_tenants())`
- Grants only to `ruru_app` role (no superuser in application)
- `installation` table for MSP-level data, `clients` table for tenant data
- Tables: `admins`, `sessions`, `clients`, `devices`, `policies`, `alerts`, `detections`, `audit`, `health_exemptions`, `client_sites`, `oidc_providers`, `enrollment_tokens`, `agent_releases`, `installation_meta`, `smtp_settings`, `client_recipients`, `client_email_settings`, `client_msp_notes`, `client_fields`

### Console CA (internal/server/enroll/consoleca.go)

- Self-signed CA created per installation, stored in DataDir
- X.509 Name Constraints (critical): only permitted DNS domains (console hostname, `.local` variant, `localhost`) and RFC 1918 + loopback IP ranges
- Leaf certificates for agent mTLS include SANs for current IPs, hostname, and permitted ranges
- DHCP IP drift handled by IP ranges in CA, not per-IP leaf certs
- `.der` fingerprint file written alongside `.crt` for integrity verification

## 3. Process and privilege model

| Process | Runs as | Network | Purpose |
|---------|---------|---------|---------|
| ruru-server | Dedicated service user (Windows/Linux) | Listens 9443 (console), 8443 (agent) | Multi-tenant management, signed command issuance |
| ruru-agent | SYSTEM (Windows) / root (Linux) | Outbound mTLS to 8443 only | Telemetry, posture, Defender mgmt, signed command execution |
| ruru-agent-updater | Same as agent | Outbound mTLS to 8443 | Atomic binary updates with rollback |
| ruru-tray | Logged-in user | None (reads local logs) | Read-only status indicator |
| ruru-console | Served by ruru-server | Browser to 9443 | Admin UI |

**Agent safety invariants:**
- Agent never executes raw shell commands; only typed signed commands with schema validation
- If a setting cannot be applied, agent reports the reason; never leaves device unreachable
- Isolation (firewall block) always keeps ruru-server addresses reachable
- Memory limits enforced via `GOMEMLIMIT` and Windows Job Object

## 4. Security boundaries

### Multi-tenancy (RLS)
- `ruru_tenants()` session variable set per request by middleware
- `FORCE ROW LEVEL SECURITY` on every tenant table
- `ruru_app` role cannot bypass; `ruru_owner` only for setup/migrations

### Admin authentication
- Passkey (WebAuthn) required for every admin; passwords optional
- Argon2id + server-side HMAC pepper (derived from master key) for password hashing
- Legacy unpeppered hashes transparently upgraded on next sign-in
- Server-side sessions: SHA-256 token hash in `__Host-ruru_session` cookie
- 12h absolute / 30m idle timeout, `session_version` bump kills all sessions on role/MFA/password/disable change
- CSRF: double submit (cookie + header `X-Ruru-CSRF`), `X-Ruru-Request: 1` header, exact Origin match, Fetch Metadata (`Sec-Fetch-Site: same-origin/none`)

### Route isolation
- `/api/msp/v1/*` — Owner and MSP Admin only (`RequireMSPScope`)
- `/api/client/v1/*` — Scoped to `tenant_id` (`RequireClientScope`), role-checked (`RequireClientScopeWithRole`)
- `/api/v1/*` — Installation-scoped (Owner, MSP Admin) or tenant-scoped with explicit checks
- `/agent/v1/*` — mTLS only, no session cookies

### Signed command pipeline (internal/signedcmd)
- Server signs command envelopes with Ed25519 (offline key)
- Agent verifies signature, replay protection (nonce + timestamp), schema, and expiry before execution
- Commands: `firewall_block_ip`, `firewall_block_path`, `kill_process`, `quarantine_file`, `isolate_device`, `run_posture_check`
- Passkey step-up required on server for any command that weakens protection or runs code on devices

### Release signing (internal/release, tools/release-signer)
- Offline Ed25519 keys (root + release roles, TUF-style)
- Bundles: manifest (JSON) + signature + artifacts (zip per OS/arch)
- Agent verifies with pinned public keys compiled into binary
- Server stores verified bundles, offers via `/agent/v1/policy`, serves downloads via `/agent/v1/releases/{id}/...`
- Canary rollout: 1 device per Client, soak time, pause on failure

## 5. Data flow

```
Admin (Browser)
    |  HTTPS 9443, session cookie, CSRF, Origin, Fetch Metadata
    v
ruru-server /api/v1/*
    |  Tenant scoping (RLS), role checks, step-up for sensitive ops
    |  Signed command creation (Ed25519 offline key)
    v
PostgreSQL (RLS enforced)          Signed command queue
    |                                      |
    |  Periodic poll (heartbeat)           |  Delivered via /agent/v1/commands
    v                                      v
ruru-agent (mTLS 8443)  <---  Verifies signature, replay, schema, expiry  ---  Executes typed action
    |                                      |
    |  Reports: heartbeat, posture, inventory, detections (JSON)
    v                                      v
PostgreSQL (RLS)                     Audit log (immutable, per-tenant)
```

## 6. Technology choices

| Area | Choice | Reason |
|------|--------|--------|
| Server language | Go (latest stable) | Single static binary, memory safe, strong TLS, minimal deps |
| Agent language | Go | Same binary properties, cross-platform |
| Console | Svelte 5 + TypeScript | Small bundle, compile-time checks, easy audit |
| Database | PostgreSQL 16 | FORCE RLS, mature, reliable |
| Agent store | SQLite (pure Go driver) | Embedded, no CGO, reliable |
| Auth | WebAuthn (passkeys) + Argon2id | Phishing-resistant, no shared secrets |
| Agent transport | mTLS (TLS 1.3) | Mutual auth, no passwords, certificate pinning |
| Defender mgmt | WMI (COM) + MpCmdRun.exe | No PowerShell, no ExecutionPolicy issues |
| Release signing | Ed25519 (offline keys) | Fast, small signatures, no RSA padding oracle risk |
| Rule format | YAML (RDL) | Human-readable, AI-agent readable |
| Posture checks | YAML catalogue | Declarative, version-controlled |
| Installer | WiX MSI (Windows) | Standard for services, proper ACLs |
| Packaging | `go build` + cross-compile | Reproducible, no Docker needed for build |

## 7. Repository layout

```
C:\RURU-helper
  AGENTS.md  CLAUDE.md  README.md  TASKS.md  THIRD_PARTY.md
  comms\         COMMS.md  STATUS.md
  docs\          ARCHITECTURE.md  THREAT_MODEL.md  SECURITY.md  DECISIONS.md  design\  research\
  cmd\           ruru-server, ruru-agent, ruru-agent-updater, ruru-tray, ruru-setup, ruru-ai
  scripts\       check.ps1  build-release.ps1  test-migrations-disposable.ps1  ci.ps1
  internal\      server\ (auth, api, agentapi, enroll, sync, setup, masterkey, mail, oidc, sanitize, isolation)
                 agent\   (enroll, state, identity, inventory, vault, posture, modules, actions, settings, report)
                 signedcmd, approval, netaddr, sign, res, shield, guard, posture, release, health, passwordvault, ipc, serverdb, updater, agent
                 webguard, approval, report, sign, etc.
  server\        migrations\ (0001_... .sql to 000N_... .sql)
  console\       src\ (Svelte 5 + TypeScript)
  console\       dist\ (built static files, embedded by server)
  packaging\     windows\ (install-server.ps1, install-agent.ps1, upgrade-local.ps1, WiX sources)
                 linux\   (systemd units, DEB/RPM scripts)
  tools\         release-signer\
  rules\         RDL detection rules
  posture\       YAML check catalogue
```

## 8. Cross-cutting documents

| Topic | Document |
|-------|----------|
| Threat model | `docs/THREAT_MODEL.md` |
| Security process | `docs/SECURITY.md` |
| Decisions (ADRs) | `docs/DECISIONS.md` |
| IPC protocol | `docs/IPC.md` |
| Agent protocol | `docs/PROTOCOL.md` |
| Event schema (RES) | `docs/schema/res.md` |
| Detection rules (RDL) | `docs/rules/rdl.md` |
| Posture checks | `posture/checks/*.yaml` |
| API reference | `docs/API.md` |
| Updates design | `docs/UPDATES.md` |
| Originality rules | `docs/CLEAN_ROOM.md` |
| Third party licences | `THIRD_PARTY.md` |