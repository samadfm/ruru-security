# B-060 Password Vault

Status: draft 1, 2026-12-09. Author: Claude (lead). Inputs: ADR-038 (vault server managed by Ruru, but this task is a zero knowledge native vault for Business edition), B-017 signed commands, ADR-029 zero knowledge escrow patterns, ADR-041 (device side controls).

**Implementation status (2026-12-09):**
- Database migration (0032): [x] Complete
- Crypto package (`internal/passwordvault`): [x] Complete
- Agent vault module (`internal/agent/vault`): [x] Complete
- Server API routes (`internal/server/api/vault.go`): [x] Complete
- PostgreSQL store (`internal/server/api/pgstore.go`): [x] Complete
- Console API (`console/src/lib/api.ts`): [x] Complete
- Console Vault page (`console/src/pages/VaultPage.svelte`): [x] Complete
- Tray vault tab: Deferred
- Security tests: Deferred
- Integration tests: Deferred

## 1. Goal and threat model

Build a zero knowledge password vault that runs on the device (agent and tray), with the server storing only ciphertext. The user's master password never leaves the device. MSP admins can never read user vaults. Shared Client vaults are supported with item keys wrapped per member.

Attackers in scope:
1. Full server compromise (database read, code execution as service).
2. 1 stolen admin session or 1 malicious MSP admin.
3. Network attacker between agent/tray and server.
4. Local non admin user on an endpoint.
5. Replay of old vault sync data.
6. Malware running as the user on the endpoint (tray runs as the user).

Out of scope for v1: browser extensions (API ready), theft of the user's device while unlocked, hardware keyloggers.

## 2. Cryptography

All crypto uses only Go standard library and `golang.org/x/crypto`. No new dependencies.

### 2.1 User vault (per user)

Key hierarchy:
1. Master key = Argon2id(master_password || device_key, salt, t=3, m=64 MiB, p=4, 32 bytes). The device_key is a 32 byte random value generated at enrolment, stored in the agent's identity store (Windows CNG / Linux keyring) and never sent to the server. This binds the vault to the device.
2. Vault encryption key (VEK) = 32 random bytes, encrypted with XChaCha20-Poly1305 using the master key. Stored in the vault header.
3. Each vault item (password, note, card, identity) is encrypted with XChaCha20-Poly1305 using a per item key (32 random bytes). The item key is wrapped (encrypted) with the VEK and stored with the item.
4. Vault header: version, argon2 params, device_key_id, master_key_salt, VEK_nonce, wrapped_VEK, created_at, updated_at.

### 2.2 Shared Client vault (per Client)

1. Each Client vault has a Client vault key (CVK) = 32 random bytes.
2. For each member (user) of the Client, the CVK is wrapped with that member's VEK (which derives from their master password + device key). The wrapped CVKs are stored in the Client vault header.
3. Items in the Client vault are encrypted with per item keys, wrapped with the CVK.
4. When a member is removed, their wrapped CVK is deleted. Rotation of CVK on removal is deferred to v2 (requires re encrypting all items).

### 2.3 Recovery key (owner held)

1. At vault creation, a recovery key (32 bytes) is generated.
2. The recovery key wraps the VEK (second wrapping alongside the master key wrapping). Stored in the vault header as `recovery_wrapped_vek`.
3. The recovery key is shown once to the user (QR code + base32 string). The user must store it offline (paper, password manager).
4. Recovery: user enters recovery key on a new device, agent derives master key from recovery key (Argon2id with a fixed salt "ruru-recovery-v1" + device_key), unwraps VEK, decrypts vault.
5. Audit: every recovery use writes an audit entry on the server (via signed command from the tray).

### 2.4 Server storage

The server stores only:
- Vault header (ciphertext, no secrets).
- Encrypted items (ciphertext, wrapped item keys).
- Sync metadata (version, device_id, updated_at).

The server never sees: master password, master key, device_key, VEK, CVK, item keys, recovery key.

## 3. Data model

### 3.1 Vault header (stored on server and device)

```go
type VaultHeader struct {
    Version           uint8   // 1
    UserID            string  // UUID
    ClientID          string  // UUID (for shared vaults, empty for personal)
    DeviceKeyID       string  // identifier for the device_key in agent identity store
    Argon2Params      Argon2Params
    MasterKeySalt     [32]byte
    VEKNonce          [24]byte           // XChaCha20-Poly1305 nonce
    WrappedVEK        []byte             // VEK encrypted with master key
    RecoveryWrappedVEK []byte            // VEK encrypted with recovery key (optional)
    WrappedCVKs       map[string][]byte  // member UserID -> CVK wrapped with member VEK (shared vaults only)
    CreatedAt         time.Time
    UpdatedAt         time.Time
    SyncVersion       uint64             // monotonic, for conflict detection
}
```

### 3.2 Vault item (stored on server and device)

```go
type VaultItem struct {
    ID            string    // UUID
    VaultID       string    // UserID or ClientID
    Type          ItemType  // password, note, card, identity, totp
    Title         string    // plaintext, searchable
    Ciphertext    []byte    // XChaCha20-Poly1305 encrypted item data
    Nonce         [24]byte
    WrappedKey    []byte    // item key wrapped with VEK (or CVK for shared)
    CreatedAt     time.Time
    UpdatedAt     time.Time
    DeletedAt     *time.Time // soft delete for sync
    SyncVersion   uint64
}
```

Item data plaintext (JSON, encrypted):
```json
{
  "username": "user@example.com",
  "password": "secret",
  "url": "https://example.com",
  "totp_secret": "JBSWY3DPEHPK3PXP",
  "notes": "Bank login",
  "card": { "number": "...", "expiry": "...", "cvv": "...", "name": "..." },
  "identity": { "name": "...", "email": "...", "phone": "...", "address": "..." }
}
```

### 3.3 Database tables

New migration continues numbering in `server/migrations/`.

```sql
-- 0032_b060_password_vault.sql
CREATE TABLE vault_headers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    client_id uuid REFERENCES clients(id) ON DELETE CASCADE, -- NULL for personal vault
    device_key_id text NOT NULL,
    argon2_params jsonb NOT NULL,
    master_key_salt bytea NOT NULL CHECK (octet_length(master_key_salt) = 32),
    vek_nonce bytea NOT NULL CHECK (octet_length(vek_nonce) = 24),
    wrapped_vek bytea NOT NULL,
    recovery_wrapped_vek bytea, -- optional
    wrapped_cvks jsonb NOT NULL DEFAULT '{}', -- member_user_id -> wrapped_cvk
    sync_version bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT vault_headers_unique_user_client UNIQUE (user_id, client_id)
);

CREATE TABLE vault_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    vault_header_id uuid NOT NULL REFERENCES vault_headers(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    type text NOT NULL CHECK (type IN ('password', 'note', 'card', 'identity', 'totp')),
    title text NOT NULL CHECK (length(title) <= 200),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) <= 65536),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 24),
    wrapped_key bytea NOT NULL,
    sync_version bigint NOT NULL DEFAULT 0,
    deleted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_vault_headers_user ON vault_headers(user_id);
CREATE INDEX idx_vault_headers_client ON vault_headers(client_id) WHERE client_id IS NOT NULL;
CREATE INDEX idx_vault_items_header ON vault_items(vault_header_id);
CREATE INDEX idx_vault_items_user ON vault_items(user_id);
CREATE INDEX idx_vault_items_sync ON vault_items(sync_version);

-- FORCE ROW LEVEL SECURITY
ALTER TABLE vault_headers FORCE ROW LEVEL SECURITY;
ALTER TABLE vault_items FORCE ROW LEVEL SECURITY;

-- Policy: users see only their own vault headers and items (personal + shared where they are a member)
CREATE POLICY ruru_tenant_isolation ON vault_headers USING (
    tenant_id = current_setting('app.current_tenant_id')::uuid
    AND (
        user_id = current_setting('app.current_user_id')::uuid
        OR client_id IN (SELECT client_id FROM client_members WHERE user_id = current_setting('app.current_user_id')::uuid)
    )
);
CREATE POLICY ruru_tenant_isolation ON vault_items USING (
    tenant_id = current_setting('app.current_tenant_id')::uuid
    AND user_id = current_setting('app.current_user_id')::uuid
);

GRANT SELECT, INSERT, UPDATE, DELETE ON vault_headers, vault_items TO ruru_app;
```

## 4. Agent and tray integration

### 4.1 Agent responsibilities

The agent holds the device_key in its identity store (Windows CNG / Linux keyring). The tray communicates with the agent over the existing Tier 1 user pipe (IPC) to request vault operations.

New IPC message types (Tier 1, user pipe):
- `vault.unlock` - derive master key from master password, return wrapped VEK and vault header
- `vault.lock` - clear derived keys from memory
- `vault.get_items` - return decrypted items (search, list)
- `vault.add_item` - encrypt and store new item
- `vault.update_item` - encrypt and update item
- `vault.delete_item` - soft delete item
- `vault.sync` - push/pull changes to/from server
- `vault.recovery_unlock` - unlock with recovery key

The agent never sends the master password or master key over IPC. The tray sends the master password to the agent only during unlock (local IPC, same user). The agent derives the master key, unwraps the VEK, and keeps the VEK in memory (locked to the agent process). The tray requests operations; the agent performs crypto and returns results.

### 4.2 Tray responsibilities

The tray app adds a "Vault" tab with:
- Search (filters decrypted titles locally)
- List of items (title, type, username, URL)
- Copy username/password/TOTP to clipboard with 30 second auto clear
- Add item modal (type selector, fields per type)
- Edit item modal
- Password generator (configurable length, character sets, pronounceable option)
- Lock vault button
- Unlock vault (master password entry, optionally Windows Hello / biometric via WebAuthn PRF as a second factor - deferred to v2)
- Recovery key entry

### 4.3 Sync protocol

1. Tray requests unlock -> agent derives keys, loads vault header and items from local cache (encrypted on disk in agent data dir), returns decrypted items to tray.
2. Tray requests sync -> agent pulls vault header and items from server (GET /api/v1/vault/sync?since=sync_version), merges (last writer wins on sync_version, conflict UI in tray if needed), pushes local changes (POST /api/v1/vault/sync with new/updated items), updates local cache.
3. Sync runs on unlock, on explicit sync button, and every 5 minutes while unlocked.
4. Server never decrypts; it only stores and serves ciphertext.

### 4.4 Shared Client vault flow

1. MSP admin creates a Client vault in console (POST /api/v1/clients/{id}/vault).
2. Server generates CVK, wraps it for each current member (using their VEK from their personal vault header), stores in vault header.
3. Member's tray syncs -> receives vault header with wrapped CVK -> agent unwraps CVK with member's VEK -> decrypts Client vault items.
4. When a new member is added, admin wraps CVK for them and updates vault header.
5. When a member is removed, their wrapped CVK is deleted from vault header.

## 5. Console API (server)

New routes under `/api/v1/vault/` (all require session auth, Client scoping with `withClient` or `withMSP`, CSRF protected for state changes, role checks, input length limits, audit entry for changes):

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/v1/vault/header` | Get user's personal vault header (and shared Client vault headers for their Clients) |
| POST | `/api/v1/vault/header` | Create personal vault header (requires master password setup flow) |
| GET | `/api/v1/vault/items` | List items (encrypted, with wrapped keys) |
| POST | `/api/v1/vault/items` | Add item (encrypted) |
| PATCH | `/api/v1/vault/items/{id}` | Update item (encrypted) |
| DELETE | `/api/v1/vault/items/{id}` | Soft delete item |
| POST | `/api/v1/vault/sync` | Bidirectional sync (pull since version, push changes) |
| POST | `/api/v1/clients/{id}/vault` | Create shared Client vault (MSP admin, Owner) |
| GET | `/api/v1/clients/{id}/vault` | Get Client vault header |
| PATCH | `/api/v1/clients/{id}/vault/members` | Add/remove members (re wrap CVK) |
| POST | `/api/v1/vault/recovery/audit` | Record recovery use (tray calls after successful recovery unlock) |

All item payloads are ciphertext + wrapped_key + nonce. Server validates sizes (title <= 200, ciphertext <= 64 KiB, wrapped_key <= 256 bytes).

## 6. MSP admin cannot read user vaults

- RLS policy on `vault_headers` and `vault_items` restricts to `user_id = current_user_id` OR `client_id IN (member clients)`.
- MSP admins (role `msp_owner`, `msp_technician`) have `tenant_id` scope but not `user_id` match for other users' personal vaults.
- Shared Client vaults are visible only to members of that Client.
- No API route allows an admin to list or decrypt another user's personal vault.

## 7. Recovery through owner held recovery key with audit

1. User loses master password -> clicks "Recover with recovery key" in tray.
2. Tray prompts for recovery key (base32 string or QR scan).
3. Agent derives master key from recovery key: Argon2id(recovery_key || device_key, salt="ruru-recovery-v1", same params).
4. Agent unwraps VEK from `recovery_wrapped_vek`.
5. Tray unlocks vault, user can set new master password (re wrap VEK).
6. Tray calls `POST /api/v1/vault/recovery/audit` with signed command (B-017 action `vault.recovery_used`) to record the event.
7. Audit entry includes: user_id, client_id, device_id, timestamp, action=vault.recovery_used.

## 8. Browser extension readiness

API designed for extensions:
- `/api/v1/vault/items` supports `?search=` and `?type=` for filtered lists.
- Items include `url` field in plaintext title area for domain matching.
- Extension would use the same sync protocol (pull/push ciphertext).
- Extension never sends master password to server.

## 9. Testing requirements

1. Tenant isolation tests: user A cannot read user B's personal vault items or headers via API.
2. Role tests: MSP admin cannot access personal vaults of users in their Clients.
3. Step up tests: creating a Client vault requires passkey step up.
4. Replay tests: sync with old sync_version is rejected.
5. Crypto tests: Argon2id params, XChaCha20-Poly1305 roundtrip, wrap/unwrap VEK and CVK, recovery key derivation.
6. Agent failure tests: if device_key unavailable, vault unlock fails gracefully with clear error; tray shows "Device not enrolled" not "Wrong password".
7. Clipboard clear test: copied secret is cleared after 30 seconds (tray side).
8. Sync conflict test: concurrent edits on two devices merge correctly (last writer wins on sync_version).

## 10. Build order

1. Design review with Gemini and Antigravity. ✅
2. Database migration (0032). ✅
3. Go crypto package (`internal/passwordvault/crypto.go`) with Argon2id, XChaCha20-Poly1305, wrap/unwrap. ✅
4. Agent vault module (`internal/agent/vault/`) with IPC handlers, local encrypted cache, sync logic. ✅
5. Server API routes (`internal/server/api/vault.go`) with RLS, validation, audit. ✅
6. PostgreSQL store implementation (`internal/server/api/pgstore.go`) with vault methods. ✅
7. Console API types and methods (`console/src/lib/api.ts`). ✅
8. Console Vault page (Svelte, using existing UI components). ✅
9. Tray vault tab (new tab in `cmd/ruru-tray/main_windows.go`, UI in Win32 - deferred).
10. Tests for all security rules and happy path (deferred).
11. Integration test: unlock, add, edit, delete, sync, shared vault, recovery (deferred).

## 11. Open questions

1. Tray UI: native Win32 (current pattern) or embedded WebView (easier for complex forms)? WebView would need WebView2 runtime. Decision: start with native Win32 for consistency, WebView later if needed.
2. Windows Hello integration: use WebAuthn PRF extension to derive a key protected by biometric, as a second factor for unlock? Deferred to v2.
3. CVK rotation on member removal: v1 marks wrapped CVK deleted; v2 rotates CVK and re encrypts all items.
4. Linux tray: not in v1 (tray is Windows only per ADR-031). Agent vault module works on Linux for future headless/CLI access.
5. Offline vault access: agent caches encrypted vault locally; tray can unlock and read offline. Sync queues changes.

## 12. Dependencies

Only existing Go dependencies:
- `golang.org/x/crypto/argon2`
- `golang.org/x/crypto/chacha20poly1305`
- `crypto/rand`, `crypto/sha256`, `encoding/hex`, `encoding/json`, `errors`, `time`, `sync`

No new third party dependencies.

---

Next step: Owner review, then Gemini hostile review, then Antigravity build.