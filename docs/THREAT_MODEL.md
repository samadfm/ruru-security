# Ruru Threat Model

Version: 1.0, 2026-12-09. Changes need a new entry in `DECISIONS.md`.

Methodology: STRIDE per component, trust boundaries from `docs/ARCHITECTURE.md`. Every mitigation is implemented in code and tested by the CI gate `scripts/check.ps1`.

## 1. Trust boundaries

| Boundary | From | To | Protection |
|----------|------|----|------------|
| TB-01 | Admin browser | ruru-server (port 9443) | TLS 1.3, session cookie (`__Host-`, HttpOnly, Secure, SameSite=Strict), CSRF double-submit, Origin exact match, Fetch Metadata (`same-origin`/`none`), passkey/WebAuthn MFA |
| TB-02 | ruru-agent | ruru-server (port 8443) | Mutual TLS 1.3, client cert pinned to Console CA with X.509 Name Constraints (critical), CA permits only console hostname + `.local` + `localhost` DNS and RFC 1918/loopback IP ranges |
| TB-03 | ruru-server | PostgreSQL | Dedicated `ruru_app` role, `FORCE ROW LEVEL SECURITY` on every tenant table, `ruru_tenants()` session variable set per request, `ruru_owner` only for setup/migrations |
| TB-04 | ruru-server (offline key) | ruru-agent | Ed25519 signed command envelopes, replay protection (nonce + timestamp), schema validation, expiry check, passkey step-up for sensitive commands |
| TB-05 | ruru-server (offline key) | ruru-agent-updater | Ed25519 signed release bundles (manifest + artifacts), pinned public keys in agent binary, atomic swap with rollback, health check, canary pause |
| TB-06 | ruru-agent (local) | Windows OS / Linux kernel | Runs as SYSTEM/root but with memory limits (GOMEMLIMIT + Job Object), no shell command execution, typed signed commands only |
| TB-07 | ruru-tray (user) | Local logs | Read-only, no IPC to core, no network |
| TB-08 | ruru-console (static) | Browser | Served by ruru-server, no external CDN, CSP with `require-trusted-types-for 'script'`, no `unsafe-inline`/`unsafe-eval` |

## 2. Assets

| Asset | Classification | Location |
|-------|----------------|----------|
| Master key (256-bit) | Crown jewel | `C:\ProgramData\Ruru\Keys\master.key` (0600, SYSTEM+Administrators) or systemd creds / Docker secret / DPAPI |
| Console CA private key | Crown jewel | Server DataDir, encrypted with master key subkey |
| Admin passkey credentials | High | PostgreSQL (public key only), passkey private keys never leave authenticator |
| Admin password hashes | High | PostgreSQL, Argon2id + HMAC pepper (master key derived) |
| Agent identity keys (ECDSA P-256) | High | Windows CNG TPM 2.0 KSP (non-exportable) or Linux 0600 file |
| Agent enrollment tokens | Medium | PostgreSQL, SHA-256 hashed, single-use, 24h TTL |
| Signed command private key | Crown jewel | Offline, never on server; only public key in agent binary |
| Release signing keys (Ed25519 root + release) | Crown jewel | Offline, `tools/release-signer` only |
| Audit log | High | PostgreSQL, immutable (INSERT only via SECURITY DEFINER), RLS enforced |
| Sensitive data scan results | Medium | Agent SQLite (path, type, count, hash only; never raw values) |
| SMTP credentials | Medium | PostgreSQL, sealed with master key subkey |

## 3. STRIDE analysis

### TB-01: Admin browser → ruru-server (console)

| Threat | Scenario | Mitigation | Test |
|--------|----------|------------|------|
| **Spoofing** | Attacker steals session cookie | `__Host-` prefix, Secure, SameSite=Strict, 12h absolute / 30m idle, `session_version` bound to role/MFA/password/disable state; rotation on sensitive action | `auth_test.go`: `TestSessionVersionBumpOnRoleChange`, `TestSessionExpiry` |
| **Spoofing** | Attacker phishes admin credentials | Passkey/WebAuthn required for every admin; passwords optional; no SMS/TOTP as primary | `auth_test.go`: `TestPasskeyOnlyAccount`, `TestB001MyAccountPepperRehashCredentialsAndRecovery` |
| **Tampering** | CSRF on state-changing API | Double-submit: `X-Ruru-CSRF` header + cookie, `X-Ruru-Request: 1` header, exact Origin match, Fetch Metadata rejects `cross-site`/`same-site` | `csrf_protection_test.go`: `TestB005CSRFOriginCustomHeaderAndFetchMetadata` |
| **Tampering** | Parameter pollution / path traversal | `sanitize` package validates all inputs, length limits, strict path segment allowlist for audit | `sanitize_test.go`, `audit_test.go`: `TestAuditTargetRedactsNonIdentifierPathValues` |
| **Repudiation** | Admin denies action | Audit log: immutable (SECURITY DEFINER function, INSERT only), per-tenant RLS, includes actor, source IP (trusted_proxies), before/after diff for policy/role changes | `audit_test.go`: `TestAuditImmutable`, `TestAuditBeforeAfterDiff` |
| **Info disclosure** | Tenant data leak via API | `FORCE ROW LEVEL SECURITY` on every table, `ruru_tenants()` set by middleware, `RequireClientScope` extracts `tenant_id` from request and checks `CanAccessTenant` | `isolation_test.go`: `TestCrossTenantIsolation`, `pg_catalog_invariant_test.go` |
| **Info disclosure** | Password hash exposure | Argon2id + server-side HMAC pepper; peppered hash never verifies without master key; legacy hashes upgraded transparently | `account_security_test.go`: `TestB001MyAccountPepperRehashCredentialsAndRecovery`, `password_rehash_test.go`: `TestB011LegacyPasswordRehashWithPepperOnNextSignIn` |
| **DoS** | Brute force login | Per-account and per-IP rate limiting (configurable), exponential backoff, audit on failures | `ratelimit_test.go`, `auth_test.go`: `TestBruteForceLockoutIdleAbsoluteExpiryAndOwnerRecovery` |
| **DoS** | Large request bodies | Body size limits in middleware, streaming parsers | `api_test.go`: request size limits |

### TB-02: ruru-agent → ruru-server (agent gateway)

| Threat | Scenario | Mitigation | Test |
|--------|----------|------------|------|
| **Spoofing** | Attacker impersonates agent | mTLS required; client cert verified against Console CA with critical Name Constraints (DNS + IP ranges); CA private key encrypted, never on disk unsealed | `enroll_test.go`, `consoleca_test.go`: `TestConsoleCANameConstraintsRejectOtherDomains` |
| **Spoofing** | Stolen agent cert used from another machine | Cert bound to device identity key (TPM-backed on Windows); enrollment token single-use, 24h TTL; interface change triggers reissue | `identity_test.go`, `enroll_test.go`: `TestAgentCertManagerHotReloadAndInterfaceChange` |
| **Tampering** | Attacker modifies agent report in transit | TLS 1.3 AEAD (AES-GCM/ChaCha20-Poly1305) | Go stdlib `crypto/tls` |
| **Tampering** | Attacker injects fake command | Commands signed by offline Ed25519 key; agent verifies signature, replay (nonce + timestamp window), schema, expiry before execution | `signedcmd/verify_test.go`, `signedcmd/replay_test.go`, `signedcmd/e2e_test.go` |
| **Repudiation** | Server denies sending command | Command envelope includes server signature, timestamp, nonce; audit log records command issuance with actor | `commands_test.go`, `audit_test.go` |
| **Info disclosure** | Agent cert reveals internal topology | CA Name Constraints limit permitted DNS to console hostname + `.local` + `localhost`; IP ranges limited to RFC 1918 + loopback | `consoleca_test.go`: `TestA2ConsoleCARFC1918LoopbackRangesAndLeafOnlyCurrentIP` |
| **EoP** | Malicious agent escalates to server | Agent API surface minimal: `/agent/v1/heartbeat`, `/report`, `/policy`, `/commands`, `/downloads`, `/install`; no admin functions; install endpoint unauthenticated but rate-limited and spike-alerted | `agentapi_test.go`, `agent_listener_test.go`: `TestAgentListener8443InstallAllowedWithoutClientCertAndOtherRoutesRefused`, `TestInstallCodeSpikeRaisesConsoleAlert` |

### TB-03: ruru-server → PostgreSQL

| Threat | Scenario | Mitigation | Test |
|--------|----------|------------|------|
| **Spoofing** | Compromised server process accesses other tenants | `ruru_app` role only; `FORCE ROW LEVEL SECURITY` on every tenant table; policy `ruru_tenant_isolation` enforces `tenant_id = ANY(ruru_tenants())`; `ruru_tenants()` set per request by middleware | `isolation_test.go`: `TestCrossTenantIsolation`, `pg_catalog_invariant_test.go`: `TestPGCatalogRLSInvariant` |
| **Tampering** | SQL injection via API | All queries use parameterized statements (`pgx`); no dynamic SQL; input validation in `sanitize` package | Code review, `sanitize_test.go` |
| **Tampering** | Audit log truncation | Audit table INSERT only via SECURITY DEFINER function; no DELETE/UPDATE grants to `ruru_app`; signed checkpoints (future) | `audit_test.go`, `pg_catalog_invariant_test.go`: `TestAuditTableNoDeleteGrant` |
| **Info disclosure** | Cross-tenant query via crafted request | Middleware sets `ruru_tenants()` from authenticated admin's tenant list; `RequireClientScope` validates requested `tenant_id` against admin's `CanAccessTenant` | `isolation_test.go`, `middleware.go` tests |
| **EoP** | `ruru_app` gains superuser | `ruru_app` is NOINHERIT, no CREATEDB, no CREATEROLE; only EXECUTE on approved functions; `ruru_owner` separate, used only by setup/migrations | Migration 0001, `masterkey` tests |

### TB-04: Signed command pipeline (offline key → agent)

| Threat | Scenario | Mitigation | Test |
|--------|----------|------------|------|
| **Spoofing** | Attacker forges command | Ed25519 signature verification with pinned public key; offline key never on server | `signedcmd/verify_test.go`, `signedcmd/e2e_test.go` |
| **Tampering** | Attacker modifies command in transit | mTLS protects transport; envelope signature covers entire command | `signedcmd/envelope_test.go` |
| **Replay** | Attacker replays old command | Nonce (16 bytes random) + timestamp (60s window) in envelope; agent tracks recent nonces in memory + persisted bloom filter | `signedcmd/replay_test.go` |
| **EoP** | Command weakens protection without step-up | Server requires passkey step-up (`auth.ActionStepUpProof`) for: `isolate_device`, `firewall_block_path` (allow), `kill_process` (critical process), `quarantine_file` (system file) | `commands_test.go`, `stepup_contract_test.go` |
| **EoP** | Command executes arbitrary code | Command schema is closed sum type; no shell, no arbitrary binary execution; only typed actions with validated parameters | `signedcmd/envelope.go`, `agent/actions/` |

### TB-05: Release signing (offline key → agent-updater)

| Threat | Scenario | Mitigation | Test |
|--------|----------|------------|------|
| **Spoofing** | Attacker distributes malicious binary | Ed25519 signature over manifest (includes SHA-256 of each artifact); pinned public keys compiled into agent binary; `tools/release-signer` offline | `release_test.go`, `agent_update_e2e_test.go`: `TestB047EndToEndSignedUpdateAndRollback` |
| **Tampering** | Supply chain compromise of build | Reproducible builds (`go build -trimpath`), SBOM, `go.sum` + `package-lock.json` 7-day cooldown, `govulncheck`, `osv-scanner`, `gosec`, `staticcheck` | `scripts/check.ps1` gates |
| **Replay** | Attacker serves old vulnerable release | Manifest includes `created_at`, `expires_at`, `release_counter` (monotonic); agent rejects expired or lower counter | `release_test.go` |
| **EoP** | Rollback to vulnerable version | Quarantine on failure; server pauses release installation-wide (canary rule: 1 device per Client); audit + alert on rollback | `agent_update_e2e_test.go`, `updater/updater_test.go` |

### TB-06: ruru-agent local operations

| Threat | Scenario | Mitigation | Test |
|--------|----------|------------|------|
| **EoP** | Malware kills agent process | Agent runs as SYSTEM/root; Windows: service recovery actions (restart), tamper protection via Defender; Linux: systemd `Restart=always`, `ProtectSystem=strict` | `agent_windows_test.go`, systemd unit |
| **EoP** | Malware modifies agent binary | Binary signed (Authenticode on Windows, checksum verified by updater); `ruru-agent-updater` verifies signature before swap | `updater/verify_test.go` |
| **Tampering** | Malware modifies agent config/policy | Policy floor enforced by signed policy from server; local changes rejected if below floor; agent settings stored in ACL-locked directory | `settings/floor.go`, `settings_test.go` |
| **Info disclosure** | Sensitive data scanned by vault sent to server | Vault runs as user (not SYSTEM); only stores path, type, count, hash; never raw values; redacted summaries only to server | `vault_test.go`, `vault/manager.go` |
| **DoS** | Resource exhaustion via scan | `GOMEMLIMIT` + Windows Job Object memory cap; scanner runs in separate restricted process (future); timeouts on all collectors | `agent/main.go`: `applyOSResourceLimits`, `inventory_test.go` |

## 4. Attack surface summary

| Entry point | Auth | Rate limit | Input validation | Logging |
|-------------|------|------------|------------------|---------|
| `/api/v1/*` (console) | Session + passkey + CSRF + Origin + Fetch Metadata | Per-IP + per-account | `sanitize` package, length limits | Audit (SECURITY DEFINER) |
| `/agent/v1/install` | Token (short-lived, single-use) | Per-IP spike alert | Bundle schema, cert pin | Audit + alert |
| `/agent/v1/*` (operational) | mTLS client cert | Per-device | Schema per endpoint | Audit |
| `/agent/v1/commands` | mTLS + signed envelope | N/A | Ed25519 verify, replay, schema, expiry | Audit |
| `/agent/v1/releases/*` | mTLS | N/A | Ed25519 verify, pinned keys | Audit |
| Console static files | Session cookie | N/A | CSP, Trusted Types | Access log |

## 5. Security testing coverage

| Area | Test file | Gate |
|------|-----------|------|
| Tenant isolation (RLS) | `internal/server/isolation/isolation_test.go`, `pg_catalog_invariant_test.go` | `go test ./internal/server/isolation/...` |
| Admin auth (passkey, session, step-up) | `internal/server/auth/auth_test.go`, `service_test.go` | `go test ./internal/server/auth/...` |
| CSRF / Fetch Metadata | `internal/server/api/csrf_protection_test.go` | `go test ./internal/server/api/... -run CSRF` |
| Signed commands (verify, replay, schema) | `internal/signedcmd/verify_test.go`, `replay_test.go`, `envelope_test.go`, `e2e_test.go` | `go test ./internal/signedcmd/...` |
| Release signing (verify, rollback, quarantine) | `internal/release/release_test.go`, `cmd/ruru-server/agent_update_e2e_test.go` | `go test ./internal/release/... ./cmd/ruru-server/... -run Update` |
| Agent enrollment (mTLS, CA constraints) | `internal/server/enroll/enroll_test.go`, `consoleca_test.go` | `go test ./internal/server/enroll/...` |
| Password pepper / rehash | `internal/server/api/account_security_test.go`, `internal/server/auth/password_rehash_test.go` | `go test ./internal/server/api/... ./internal/server/auth/... -run Pepper` |
| Audit immutability | `internal/server/api/audit_test.go`, `pg_catalog_invariant_test.go` | `go test ./internal/server/api/... ./internal/server/isolation/... -run Audit` |
| OIDC RBAC / isolation | `internal/server/api/oidc_settings_test.go` | `go test ./internal/server/api/... -run OIDC` |
| Health exemptions (step-up, expiry, score) | `internal/server/api/health_exemptions_test.go` | `go test ./internal/server/api/... -run HealthExemption` |
| Install code spike alert | `cmd/ruru-server/agent_listener_test.go` | `go test ./cmd/ruru-server/... -run Spike` |

## 6. Residual risks (accepted with mitigations)

| Risk | Reason | Mitigation |
|------|--------|------------|
| Compromised admin browser steals session | Passkey prevents phishing but not session theft from compromised endpoint | Short session lifetime (12h/30m), `session_version` rotation on any sensitive change, audit on all actions |
| Offline signing key compromised | Crown jewel; if lost, all agents and releases at risk | Keys generated and stored offline; `tools/release-signer` requires passphrase; key rotation procedure documented |
| PostgreSQL superuser compromised | `ruru_owner` needed for migrations | `ruru_owner` password rotated at setup; `owner.env` ACL'd to SYSTEM+Administrators; migrations run via `ruru-server migrate` CLI only |
| Defender Tamper Protection blocks Ruru actions | By design; Ruru never bypasses Tamper Protection | Console shows guided steps for user to approve in Windows Security |
| Agent on Linux without TPM | Key stored as 0600 file | File ACL enforced; future: support Linux TPM 2.0 via `tpm2-tss` |
| Supply chain attack on Go dependencies | `go.sum` + 7-day cooldown, `govulncheck`, `osv-scanner`, vendored stdlib first | `scripts/check.ps1` runs all scanners; `THIRD_PARTY.md` tracks every dependency with licence |

## 7. Incident response hooks

- Audit log: `SELECT * FROM audit WHERE tenant_id = ? ORDER BY created_at DESC` (immutable, per-tenant)
- Alert on: install code spike, health exemption created/revoked, rollback, failed command, failed enrollment, role change, OIDC config change
- Break-glass: `ruru-server auth` CLI (local only) for owner lockout recovery (recovery codes, MFA reset)
- Offline release code: Owner can generate device-bound release code for isolated device when server unreachable

## 8. Compliance references

- OWASP ASVS Level 2: Auth (V2), Session (V3), Access Control (V4), Input Validation (V5), Crypto (V7), Logging (V8), Config (V12)
- MITRE ATT&CK: Detection rules tagged with technique IDs; posture checks map to mitigations
- ISO 27001 Annex A: A.5 (Policies), A.6 (Organization), A.8 (Assets), A.9 (Access), A.12 (Operations), A.13 (Communications), A.16 (Incident)