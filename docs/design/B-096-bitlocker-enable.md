<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-096 BitLocker enable from the device page

Status: DRAFT (Claude, 17 Dec 2026)

## 1. Problem and goal

Admins need to turn on BitLocker for a drive from the device page in the console. The action must arrive at the agent as a signed command (consistent with B-017), the recovery key must be escrowed to the server encrypted to the Client public key (zero knowledge, never logged), and the admin must approve with a passkey step-up. The agent must validate TPM presence and Windows edition support before encryption begins. If anything fails, the drive must not be left encrypted without a stored recovery key.

## 2. What exists today (quoted file names)

### Server API and database
- `internal/server/api/bitlocker.go`:
  - `handleListBitLockerDriveStatus` (GET `/api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/drives`)
  - `handleListBitLockerRecoveryKeys` (GET `/api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/keys`)
  - `handleRevealBitLockerRecoveryKey` (POST `/api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/keys/{keyID}/reveal`) with passkey step-up
  - `handleCreateBitLockerEnableCommand` (POST `/api/v1/clients/{clientID}/bitlocker/enable`) creates a signed command with action `bitlocker.enable`
  - `BitLockerEnableParams` struct: mount, encryption_method, tpm_required, warning_days, recovery_key_escrow

- `server/migrations/0039_b066_bitlocker.sql`:
  - `bitlocker_drive_status` table with FORCE ROW LEVEL SECURITY (tenant_id, device_id, mount, protection_status, encryption_method, conversion_status, tpm_protector, key_protector_types)
  - `bitlocker_recovery_keys` table with FORCE ROW LEVEL SECURITY (tenant_id, device_id, mount, key_id, ciphertext, nonce, client_public_key, escrowed_at, rotation_due_at) — zero knowledge escrow
  - `bitlocker_key_access_audit` table with FORCE ROW LEVEL SECURITY — every decryption request recorded
  - Grants to `ruru_app`

- `internal/signedcmd/envelope.go`: allowed actions list (firewall.enable, defender.quick_scan, net.isolate, policy.apply, software.install, etc.) — `bitlocker.enable` not yet in allowlist

### Agent inventory collection
- `internal/agent/inventory/collector_windows.go`:
  - `collectBitLockerStatus(root string)` queries `Win32_EncryptableVolume` WMI for ProtectionStatus, EncryptionMethod, ConversionStatus, KeyProtectorTypes; falls back to shell property `System.Volume.BitLockerProtection` when non-elevated
  - Returns: status (on/off/encrypting/decrypting/suspended/locked/unknown), driveType (os/fixed/removable), encMethod, tpm bool, protectors []string

### Agent signed command execution
- `cmd/ruru-agent/signed_commands.go`: `processSignedCommands` switches on `vc.Envelope.Action` and dispatches to handlers (firewall, defender, net, policy, windows_update, software, script, shadow_copy, diag) — no `bitlocker.enable` case yet

### Console
- `console/src/lib/api.ts`: `createBitlockerEnableCommand` calls `/api/v1/clients/{clientId}/bitlocker/enable` with targets, action `bitlocker.enable`, params
- `console/src/pages/DeviceDetailPage.svelte`: Disks tab shows BitLocker status badge; BitLocker tab shows recovery keys with Reveal button (passkey step-up); no "Turn on BitLocker" button yet

## 3. New signed command action

### Action name
`bitlocker.enable`

### Params (JSON)
```json
{
  "mount": "C:",
  "encryption_method": "XTS_AES_256",
  "tpm_required": true,
  "warning_days": 0,
  "recovery_key_escrow": true
}
```

### Validation (server side, in `handleCreateBitLockerEnableCommand`)
- `mount`: required, pattern `^[A-Za-z]:$` (single letter + colon)
- `encryption_method`: one of `AES_128`, `AES_256`, `XTS_AES_128`, `XTS_AES_256`, `AES_128_DIFFUSER`, `AES_256_DIFFUSER` (default `XTS_AES_256`)
- `tpm_required`: boolean (default true)
- `warning_days`: integer 0..30 (default 0)
- `recovery_key_escrow`: boolean (default true)

### Passkey step-up binding
The step-up challenge is bound to a canonical target containing:
```json
{
  "version": 1,
  "action": "bitlocker.enable",
  "target": {
    "client_id": "<uuid>",
    "device_id": "<uuid>",
    "mount": "C:",
    "encryption_method": "XTS_AES_256",
    "tpm_required": true,
    "warning_days": 0,
    "recovery_key_escrow": true
  }
}
```
Fields bound: `client_id`, `device_id`, `mount`, `encryption_method`, `tpm_required`, `warning_days`, `recovery_key_escrow`. Any change to these fields invalidates the step-up.

## 4. Agent side steps

### New handler in `cmd/ruru-agent/signed_commands.go`
Add case `signedcmd.ActionBitlockerEnable` (new constant in `internal/signedcmd/envelope.go`) calling `executeBitlockerEnable`.

### Pre-flight checks (agent, before encryption)
1. **Windows edition**: Must be Pro, Enterprise, or Education. Home edition cannot use BitLocker. Check via registry `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EditionID`.
2. **TPM presence** (if `tpm_required=true`): Query `Win32_Tpm` WMI for `IsEnabled_InitialValue` and `IsActivated_InitialValue`. If no TPM or TPM not ready, fail with clear reason.
3. **Drive eligibility**: Mount must exist, be NTFS, fixed or OS drive. Removable drives only if BitLocker To Go is configured separately (out of scope for this action).
4. **Already encrypted**: If `ProtectionStatus == 1` (on) or `ConversionStatus == 2` (encrypting), report "already encrypted" and succeed (idempotent).
5. **Server reachability**: Verify agent can reach at least one configured server endpoint (reuse `guard.ResolveServerEndpoints` logic from net.isolate) so isolation rule never blocks the server.

### Encryption execution
Use `manage-bde.exe` (preferred, native, no PowerShell dependency) with the following sequence:

```cmd
manage-bde -on <mount> -encryption <method> [-tp] [-rp]
```

- `-encryption`: maps `XTS_AES_256` → `XTS_AES_256`, `AES_256` → `AES_256`, etc. (exact manage-bde names)
- `-tp`: add if `tpm_required=true` (adds TPM protector)
- `-rp`: add if `recovery_key_escrow=true` (generates numerical password recovery key)

If `-rp` is used, `manage-bde` outputs the recovery key to stdout. Capture it.

### Recovery key escrow (zero knowledge)
If `recovery_key_escrow=true` and a recovery key was generated:
1. Agent fetches Client public key from server (via existing mTLS channel, already has it from enrollment or key rotation).
2. Generate ephemeral X25519 key pair.
3. Compute shared secret = X25519(ephemeral_priv, client_pub).
4. Derive encryption key = HKDF-SHA256(shared_secret, info="ruru-bitlocker-escrow-v1").
5. Encrypt recovery key (numerical password string) with XChaCha20Poly1305 using derived key, 12-byte nonce from `crypto/rand`.
6. Send to server via new API `POST /api/v1/clients/{clientID}/devices/{deviceID}/bitlocker/keys` with body: `{mount, key_id, ciphertext, nonce, client_public_key}`. Server stores in `bitlocker_recovery_keys`.
7. **Order of operations (critical)**:
   - Step 1: Run `manage-bde -on ... -rp` → capture recovery key
   - Step 2: Encrypt and escrow recovery key to server
   - Step 3: Only if escrow succeeds, report command executed
   - If escrow fails: run `manage-bde -protectors -delete <mount> -type RecoveryPassword` to remove the un-escrowed protector, then report failure. **Never leave the drive encrypted without a stored key.**

### Post-encryption
- Wait for `manage-bde` to return (encryption starts async in background).
- Query `Win32_EncryptableVolume` for updated `ProtectionStatus` and `ConversionStatus`.
- Report status back to server via command result with detail including mount, encryption_method, tpm_used, key_id (if escrowed).

### manage-bde vs PowerShell
Prefer `manage-bde.exe` (system binary, resolved via `agent.ResolveSystemBinary("manage-bde")`). Fallback to PowerShell `Enable-BitLocker` only if manage-bde not found (should not happen on supported editions). Never use raw COM/WMI for encryption (too complex, error prone).

## 5. Failure modes and safe behaviour

| Failure | Behaviour |
|---|---|
| Windows Home edition | Fail immediately: "BitLocker not available on Windows Home edition" |
| No TPM and `tpm_required=true` | Fail: "TPM required but not present or not ready" |
| Drive already encrypted | Succeed idempotently: report "already encrypted", no changes |
| Drive not NTFS | Fail: "Drive must be NTFS for BitLocker" |
| `manage-bde -on` fails (permission, etc.) | Report error detail from manage-bde stderr; drive unchanged |
| Recovery key generated but escrow upload fails | Delete the recovery protector via `manage-bde -protectors -delete <mount> -type RecoveryPassword`; report failure; drive remains unencrypted or encrypted without recovery key (which is unsafe, so we remove the protector) |
| Server unreachable during escrow | Retry once with backoff; if still fails, delete protector and fail |
| Reboot required | Report "reboot required to complete encryption"; agent continues monitoring and reports final status on next check-in |
| Agent crashes mid-operation | On restart, agent checks drive status; if encrypting without escrowed key, attempts escrow or removes protector |

## 6. Audit log entries

- **Command creation** (server): `command.created` with details `command_action=bitlocker.enable`, `mount`, `encryption_method`, `tpm_required`, `warning_days`, `recovery_key_escrow`, `target_count`
- **Command execution result** (server): `command.executed` or `command.failed` with detail from agent
- **Recovery key escrow** (server): `bitlocker.key_escrowed` on `CreateBitLockerRecoveryKey` with `mount`, `key_id`
- **Recovery key reveal** (server): existing `bitlocker_key_access_audit` entry (step-up verified, reason, admin)

## 7. Threat model table

| Asset | Attacker | Abuse case | Control | Test |
|---|---|---|---|---|
| BitLocker keys | Rogue technician | Enable BitLocker without approval | Passkey step-up + signed command + audit log | Test: signed command without step-up fails |
| BitLocker keys | Compromised agent | Fake escrow upload, keep key | Agent encrypts to Client pubkey; server stores only ciphertext; agent never sees plaintext after escrow | Test: agent cannot decrypt stored key |
| BitLocker keys | Replay attack | Reuse old signed command | Signed command has nonce, expiry, monotonic clock check, replay detection in `signedcmd.Verify` | Test: replayed command rejected |
| Recovery key | Key leak | Server logs plaintext key | Zero knowledge: agent encrypts before send; server never logs ciphertext/nonce in list view; reveal requires step-up | Test: list API never returns ciphertext |
| Drive encryption | Malicious admin | Encrypt drive without TPM on purpose | `tpm_required` param bound in step-up; agent validates TPM if required; server validates params | Test: tpm_required=true fails without TPM |

## 8. Invariants with named tests

1. **BitLocker enable requires signed command**: Console cannot call agent directly. Test: `TestBitlockerEnableSignedCommand` in server API tests.
2. **Passkey step-up binds all params**: Changing any param invalidates step-up. Test: `TestBitlockerEnableStepUpBinding` in auth tests.
3. **Recovery key never logged**: List API omits ciphertext/nonce; server logs only metadata. Test: `TestBitlockerKeyListNoCiphertext` in API tests.
4. **Escrow before commit**: If escrow fails, protector removed. Test: `TestBitlockerEscrowFailureRollback` in agent tests (mock server failure).
5. **TPM requirement enforced**: Agent checks TPM when `tpm_required=true`. Test: `TestBitlockerEnableTpmRequired` in agent tests.
6. **Tenant isolation**: All BitLocker tables have FORCE RLS. Test: `TestBitlockerTenantIsolation` in DB tests.
7. **Idempotent on already encrypted**: Re-running command succeeds without changes. Test: `TestBitlockerEnableIdempotent` in agent tests.
8. **Replay protection**: Same command_id cannot execute twice. Test: `TestBitlockerEnableReplay` in signedcmd e2e tests.

## 9. Console UI states

### Disks tab (existing, enhanced)
- Add "Turn on BitLocker" button per row where `bitlocker_status === 'off'`
- Button opens SignedCommandModal (existing component) with:
  - Action: "Enable BitLocker"
  - Drive: mount letter
  - Encryption method: dropdown (XTS_AES_256 default, others listed)
  - Require TPM: checkbox (checked default)
  - Warning days: number input (0 default, max 30)
  - Escrow recovery key: checkbox (checked default)
  - Reason field (required, 10..1000 chars)
  - Passkey step-up triggered on submit
- While command pending: button shows "Pending…" disabled
- After execution: row refreshes, status badge updates to "encrypting" then "on"
- Error: inline toast with agent detail (e.g., "TPM not ready")

### BitLocker tab (existing)
- Unchanged: shows escrowed keys, Reveal button with step-up

### Help text (InfoTip on each setting)
- Encryption method: "XTS-AES 256 is recommended for modern hardware. AES 256 is compatible with older Windows versions."
- Require TPM: "When on, BitLocker will use the device TPM. If no TPM is present, the action will fail. Turn off only for legacy devices without TPM."
- Warning days: "Number of days to warn the user before enforcement. Zero means immediate."
- Escrow recovery key: "Stores the recovery key encrypted to the Client key. Only Owner or MSP Admin can reveal it with a passkey. Never leave a drive encrypted without a stored key."

## 10. Rollout and rollback

- New migration (next free number) if any schema change needed (none expected; uses existing tables).
- `bitlocker.enable` added to `allowedActions` in `internal/signedcmd/envelope.go`.
- Agent handler added in `cmd/ruru-agent/signed_commands.go`.
- Console button gated behind existing `software_install` feature flag (same as other signed commands).
- Rollback: remove action from allowlist, remove handler, hide button via feature flag.

## 11. Acceptance criteria

1. Admin can click "Turn on BitLocker" on a drive with status "off" in Disks tab.
2. Modal opens with all params, InfoTips on each, passkey step-up on submit.
3. Signed command created, appears in command log with audit entry.
4. Agent verifies signature, checks edition/TPM/drive, runs `manage-bde -on`.
5. Recovery key generated, encrypted to Client public key, escrowed to server.
6. If escrow fails, protector removed, command fails, drive not left encrypted without key.
7. Command result reported back, console updates drive status to "encrypting" then "on".
8. All quality gates pass: gofmt, go build, go vet, go test, npm check, npm lint, npm build.

## 12. Review log

- Gemini hostile review: pending
- Antigravity review: pending
- Sam approval: pending