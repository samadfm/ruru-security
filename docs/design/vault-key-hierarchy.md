# Vault Key Hierarchy and Extension Threat Model

Status: draft 2, 2026-12-15. Author: Ruru engineering. Inputs: B-060 password vault, B-017 signed commands, ADR-029 zero knowledge escrow patterns, ADR-041 device side controls, extension implementation in `extension/`.

## 1. Vault Key Hierarchy Specification

### 1.1 Target Model Overview

The vault uses a hierarchical key derivation scheme where each level adds isolation and scope. The master password never leaves the device. All encryption uses XChaCha20-Poly1305 with AAD binding tenant ID, Client ID, item ID, and field name.

```
Master Password (user memorised)
       │
       ▼
Argon2id(master_password, master_key_salt, t=3, m=64 MiB, p=4, 32 bytes)
       │
       ▼
Master Key (32 bytes)
       │
       ├──────────────────────────────┬──────────────────────────────┐
       ▼                              ▼                              ▼
HKDF-Stretch                     Recovery Key Path              Per User Symmetric Key
(Master Key)                     (separate derivation)          (VEK - Vault Encryption Key)
       │                              │                              │
       ▼                              ▼                              ▼
  Stretched                      Recovery                    VEK (32 random bytes)
  Master Key                     Master Key                  wrapped with HKDF-stretched
  (for key                       (Argon2id with              master key (stored in
   derivation)                   fixed salt)                  personal vault header)
       │                              │                              │
       ▼                              ▼                              ▼
                                Recovery                     Per Client Organisation Key
                                Wrapped VEK                  (CVK - Client Vault Key)
                                                     32 random bytes
                                                     wrapped for each member
                                                     with their X25519 public key
                                                     (sealed box)
                                                     │
                                                     ▼
                                              Per Item Key (IEK)
                                              32 random bytes per item
                                              wrapped with VEK (personal)
                                              or CVK (shared Client vault)
                                              │
                                              ▼
                                      Item plaintext encrypted
                                      with XChaCha20-Poly1305
                                      AAD = tenant_id:client_id:item_id:field_name
```

### 1.2 Detailed Key Derivation

#### 1.2.1 Device Key
- Generated once at device enrolment: 32 cryptographically random bytes.
- Stored in the OS credential store: Windows CNG (Key Storage Provider), Linux libsecret/keyring, macOS Keychain.
- Never transmitted to the server. Never backed up by Ruru.
- Identified by `device_key_id` (UUID) stored in the personal vault header.
- **Device key is no longer used in master key or recovery key derivation.** It only wraps a locally cached copy of the VEK for quick unlock on that machine.

#### 1.2.2 Master Key
```
master_key = Argon2id(
    password_bytes,
    salt = master_key_salt (32 bytes, random per vault),
    t = 3 iterations minimum,
    m = 64 MiB minimum,
    p = 4 parallelism,
    output_len = 32 bytes,
    algorithm = argon2id
)
```
- `master_key_salt` is generated fresh per vault (per user personal vault).
- Argon2 parameters are stored in the vault header and validated on read (memory >= 64 MiB, iterations >= 3, algorithm = argon2id).
- **Device key is NOT prepended to the password.** The master key derives from password + salt only.

#### 1.2.3 HKDF-Stretched Master Key (for Key Derivation)
```
stretched_master_key = HKDF-SHA256(
    IKM = master_key,
    salt = "ruru-vault-key-derivation-v1" (fixed 32 byte string),
    info = "stretched-master-key" || vault_type || vault_id,
    L = 32 bytes
)
```
- Used as the input key material for wrapping the VEK and wrapping the X25519 private key.
- Separates the master key used for VEK wrapping from the raw master key.

#### 1.2.4 VEK Wrap Key (from HKDF)
```
vek_wrap_key = HKDF-SHA256(
    IKM = master_key,
    salt = "ruru-vault-key-derivation-v1",
    info = "ruru-vek-wrap-v1" || vault_type || vault_id,
    L = 32 bytes
)
```
- Used to wrap (encrypt) the VEK with XChaCha20-Poly1305:
  - AAD = `ruru-vault-vek-v1:{device_key_id}`
  - Nonce = random 24 bytes (stored as `vek_nonce`)
- Stored in personal vault header as `wrapped_vek`.

#### 1.2.5 Per User Symmetric Key (VEK - Vault Encryption Key)
- Generated randomly: 32 bytes.
- Wrapped with `vek_wrap_key` (derived from master key via HKDF) using XChaCha20-Poly1305.
- On unlock: master key derives `vek_wrap_key`, unwraps VEK; VEK stays in memory while vault is unlocked.
- **The device key may wrap a locally cached copy of the VEK for quick unlock on that machine only.** This cached copy is never synced to the server.

#### 1.2.6 X25519 Key Pair (Per User)
- Generated at first vault creation: X25519 key pair (32 byte private, 32 byte public).
- Public key stored on the user profile on the server (admins table) in plaintext.
- Private key wrapped by the user's VEK (using `vek_wrap_key` with info `ruru-x25519-wrap-v1`):
  - AAD = `ruru-x25519-wrap-v1:{user_id}`
  - Nonce = random 24 bytes
- Stored in personal vault header as `wrapped_x25519_privkey` and `x25519_wrap_nonce`.
- Used for sealing Client Vault Keys (CVKs) to each member.

#### 1.2.7 Recovery Key Path
- Generated at vault creation: 32 random bytes.
- Presented to user once as base32 string and QR code. User must store offline.
- Derives a recovery master key:
```
recovery_master_key = Argon2id(
    recovery_key,
    salt = recovery_salt (32 bytes, random per vault, stored in header),
    t = 3, m = 64 MiB, p = 4, output_len = 32
)
```
- **Device key is NOT used in recovery key derivation.**
- Derives recovery VEK wrap key via HKDF:
```
recovery_vek_wrap_key = HKDF-SHA256(
    IKM = recovery_master_key,
    salt = "ruru-vault-key-derivation-v1",
    info = "ruru-vek-wrap-v1" || vault_type || vault_id,
    L = 32 bytes
)
```
- Recovery VEK wrap key wraps the same VEK (second wrapping):
  - AAD = `ruru-vault-vek-v1:{device_key_id}` (same AAD as master key wrapping)
  - Nonce = random 24 bytes
- Stored in personal vault header as `recovery_wrapped_vek`.
- Recovery use is audited on the server (signed command from agent).

#### 1.2.8 Per Client Organisation Key (CVK - Client Vault Key)
- Generated randomly when a Client vault is created: 32 bytes.
- For each member of the Client, the CVK is wrapped with that member's X25519 public key (sealed box / crypto_box_seal):
  - No AAD needed for sealed box (ephemeral key derivation provides context binding)
  - The sealed box contains: ephemeral_pubkey || ciphertext
- Wrapped CVKs stored in client vault header as `wrapped_cvks` map: `member_user_id` -> `{wrapped_cvk, nonce}`.
- When a member is removed from the Client:
  - Their wrapped CVK entry is deleted from `wrapped_cvks`.
  - **CVK rotation is required**: generate new CVK, re-wrap for all remaining members with their X25519 public keys, re-encrypt all items with new per-item keys wrapped by new CVK. Until rotation, the removed member could decrypt items if they retained the old wrapped CVK.

#### 1.2.9 Per Item Key (IEK - Item Encryption Key)
- Generated randomly per item: 32 bytes.
- Wrapped with VEK (personal vault) or CVK (shared Client vault):
  - AAD = `tenant_id:client_id:item_id:field_name` (see 1.3)
  - Nonce = random 24 bytes
- Stored with the item as `wrapped_key`.
- Item plaintext encrypted with IEK using XChaCha20-Poly1305 with same AAD.

### 1.3 XChaCha20-Poly1305 AAD Binding

Every encryption operation uses AAD (Additional Authenticated Data) to bind the ciphertext to its context:

| Operation | AAD Format |
|-----------|------------|
| VEK wrapping (master key) | `ruru-vault-vek-v1:{device_key_id}` |
| VEK wrapping (recovery key) | `ruru-vault-vek-v1:{device_key_id}` |
| X25519 private key wrapping | `ruru-x25519-wrap-v1:{user_id}` |
| CVK wrapping (per member, sealed box) | N/A (sealed box) |
| IEK wrapping (personal) | `{tenant_id}:{client_id}:{item_id}:{field_name}` |
| IEK wrapping (shared) | `{tenant_id}:{client_id}:{item_id}:{field_name}` |
| Item plaintext encryption | `{tenant_id}:{client_id}:{item_id}:{field_name}` |

- `tenant_id`: UUID of the tenant (MSP or direct customer).
- `client_id`: UUID of the Client organisation. For personal vaults, this is empty string. For shared vaults, this is the Client ID.
- `item_id`: UUID of the vault item.
- `field_name`: The specific field being encrypted (e.g., "password", "totp_secret", "notes", "card.number"). For whole-item encryption where the item data is JSON, the field name is "item".

This binding prevents:
- Moving a wrapped key from one item to another.
- Moving an item from one Client to another.
- Moving a vault item from one tenant to another.
- Replay of a wrapped key in a different context.

### 1.4 Master Password Change (Fast)

1. User enters current master password and new master password in the tray/console.
2. Agent verifies current password by deriving master key and unwrapping VEK.
3. Generate new `master_key_salt` (32 bytes).
4. Derive new master key with new password + new salt.
5. Derive new `vek_wrap_key` via HKDF from new master key.
6. Re-wrap VEK with new `vek_wrap_key` (new nonce, same AAD).
7. If recovery key is set up, re-wrap VEK with recovery `vek_wrap_key` (new nonce, same AAD).
8. Re-wrap X25519 private key with new `vek_wrap_key` (new nonce, same AAD).
9. Update personal vault header with new salt, new wrapped VEK, new recovery wrapped VEK, new wrapped X25519 private key, increment sync_version.
10. Sync to server.
11. Zero all intermediate keys in memory.

The recovery key remains valid after master password change because it wraps the same VEK.

### 1.5 Full Vault Key Rotation (Optional, Slow)

1. User initiates full rotation in console (requires passkey step up).
2. Generate new master key salt, new recovery salt, new VEK, new X25519 key pair.
3. Derive new master key from current master password + new master key salt.
4. Derive new `vek_wrap_key` via HKDF.
5. Wrap new VEK with new `vek_wrap_key`.
6. Wrap new X25519 private key with new `vek_wrap_key`.
7. Derive new recovery master key from recovery key + new recovery salt.
8. Derive new recovery `vek_wrap_key` via HKDF.
9. Wrap new VEK with new recovery `vek_wrap_key`.
10. For each item in the vault:
    - Decrypt item with old IEK (unwrapped with old VEK).
    - Generate new IEK.
    - Encrypt item with new IEK using new AAD format.
    - Wrap new IEK with new VEK (personal) or new CVK (shared).
11. For each Client vault the user is a member of:
    - Request CVK rotation (admin action) or re-wrap CVK with new X25519 public key.
12. Update personal vault header with all new values, increment sync_version.
13. Sync all changes to server in one transaction.
14. Zero all intermediate keys in memory.

### 1.6 Removing a User from a Client (CVK Rotation)

**Required for security.** When a user is removed from a Client organisation:

1. Admin initiates removal in console (requires passkey step up).
2. Server generates new CVK (32 random bytes).
3. For each remaining member, wrap new CVK with their X25519 public key (fetch their public key from admins table).
4. For each item in the Client vault:
    - Decrypt item with old IEK (unwrapped with old CVK).
    - Generate new IEK.
    - Encrypt item with new IEK.
    - Wrap new IEK with new CVK.
5. Update client vault header with new `wrapped_cvk` (for vault creator) and new `wrapped_cvks` map (only remaining members).
6. Push all updated items and header to server in one sync transaction.
7. Audit entry: `vault.cvk_rotated` with actor, client_id, removed_user_id.

### 1.7 Device Keys

- Each enrolled device has its own device key (32 bytes) stored in OS keyring.
- Device key ID (`device_key_id`) stored in personal vault header.
- A personal vault header is bound to one device key for quick unlock caching.
- To use the vault on a new device:
  - User unlocks vault on enrolled device.
  - User initiates "Add device" flow.
  - New device generates its own device key.
  - Tray/agent wraps the VEK with a key derived from the new device key (using a setup token signed by the enrolled device's agent).
  - New personal vault header entry created for the new device (or the existing header is updated with additional wrapped VEK per device).
  - **Current implementation:** One personal vault header per device per user. The `device_key_id` in the header identifies which device key unlocks the cached VEK. Multi-device support requires creating a personal vault header per device.
- Device revocation: admin can revoke a device in console. This deletes the personal vault header for that device_key_id. The device can no longer quick-unlock the vault (must use master password).

## 2. Extension Threat Model

### 2.1 Architecture Summary

The browser extension (`extension/`) is a Manifest V3 extension with:
- **Popup** (`src/popup/`): UI for unlocking, listing, adding, editing items.
- **Options** (`src/options/`): Settings page.
- **Content Script** (`src/content/`): Runs in web pages, detects login forms, fills credentials, offers to save.
- **Background Service Worker** (`src/background/`): Holds vault session (VEK, decrypted items in memory), handles crypto, communicates with server via API, mediates all extension page ↔ content script communication.

Communication:
- **Only** `chrome.runtime.sendMessage` / `chrome.runtime.onMessage` between popup, options, content scripts, and background worker.
- **No** `postMessage` to/from page scripts.
- **No** `externally_connectable` for web pages (the manifest declares it for local development only: `*://*.ruru.local/*`, `*://localhost:*/*`, `*://127.0.0.1:*/*`; production builds must remove this).
- Tokens (access, refresh, CSRF) held **only in memory** in the background worker. Never written to `chrome.storage`, `localStorage`, or `IndexedDB`.
- Autofill uses exact origin matching: content script sends page origin to background; background returns only credentials where `item.url.origin === page_origin`.

### 2.2 Threat Actors and Capabilities

| Threat Actor | Capabilities | What They Can Do | What They Cannot Do |
|--------------|--------------|------------------|---------------------|
| **Compromised web page** (malicious site, XSS on legitimate site) | Full control of page DOM, JS execution in page context, network requests to any origin | - See autocomplete suggestions if browser shows them<br>- Submit forms to steal credentials user typed<br>- Phish user with fake login UI<br>- Request `GET_CREDENTIALS_FOR_ORIGIN` from content script (but content script validates origin) | - Cannot call `chrome.runtime.sendMessage` to background (only extension pages and content scripts can)<br>- Cannot read content script variables (isolated world)<br>- Cannot access background worker memory (VEK, tokens, decrypted items)<br>- Cannot trigger autofill without user interaction (content script only fills on `AUTOFILL_CREDENTIAL` from popup via background) |
| **Compromised content script** (supply chain attack on extension build, or exploited bug in content script) | Runs in isolated world, can send `chrome.runtime.sendMessage` to background, can read/write page DOM | - Call `GET_CREDENTIALS_FOR_ORIGIN` for any origin (background validates vault unlocked)<br>- Call `SAVE_CREDENTIAL_FOR_ORIGIN` with attacker-controlled data<br>- Read filled credentials from page DOM after autofill<br>- Exfiltrate data via `fetch` to attacker server (if CSP allows) | - Cannot directly access background worker memory (VEK, tokens)<br>- Cannot decrypt items (decryption happens in background)<br>- Cannot bypass origin check in `getCredentialsForOrigin` (background compares `item.url.origin === sender.origin`)<br>- Cannot access tokens (only background holds them) |
| **Compromised server** (full DB read, code execution as service) | Reads all vault headers, wrapped keys, ciphertexts, sync metadata; can modify responses | - See encrypted items, wrapped IEKs, wrapped VEKs, wrapped CVKs<br>- See Argon2 params, salts, nonces<br>- Serve stale sync data (replay)<br>- Delete or corrupt vault data | - Cannot derive master key (needs master password)<br>- Cannot unwrap VEK (needs master key via HKDF)<br>- Cannot unwrap IEKs (needs VEK or CVK)<br>- Cannot decrypt item plaintext (needs IEK)<br>- Cannot forge valid AAD (tenant_id, client_id, item_id bound in ciphertext)<br>- Cannot bypass RLS (tenant isolation enforced by DB policy) |
| **Compromised background worker** (extension bug, malicious update) | Full access to VEK, decrypted items in memory, tokens, all `chrome.runtime` APIs | - Read all decrypted vault items<br>- Exfiltrate items via `fetch` to any origin (background has `host_permissions: []` but can request optional host permissions)<br>- Modify items before sync<br>- Disable auto-lock | - Cannot access device key (stored in OS keyring, accessed via native messaging - not implemented in v1)<br>- Cannot derive master key from password (password never sent to background; unlock happens in background but password is zeroed after derivation)<br>- Cannot bypass server RLS (server enforces tenant isolation) |

### 2.3 Security Properties

1. **Zero knowledge**: Server never sees master password, master key, device key, VEK, CVK, IEK, recovery key, or plaintext item data.
2. **Origin isolation**: Autofill only fills credentials where the stored URL origin exactly matches the page origin. No wildcard or suffix matching.
3. **No page bridge**: Content script never uses `window.postMessage` to communicate with page scripts. All communication goes through background worker via `chrome.runtime`.
4. **Tokens in memory only**: Access tokens, refresh tokens, CSRF tokens held in background worker variables. Never persisted. On extension restart or vault lock, tokens are cleared.
5. **Sender validation**: Background worker validates `sender.id === chrome.runtime.id` on every message. Rejects messages from web pages or other extensions.
6. **Extension page restriction**: Sensitive operations (`LOGIN_PASSWORD`, `UNLOCK_VAULT`, `CHANGE_MASTER_PASSWORD`, `CREATE_VAULT`, `ADD_ITEM`, etc.) only allowed from extension pages (`sender.url.startsWith(chrome.runtime.getURL(''))`). Content scripts cannot call these.
7. **Vault lock on inactivity**: Background worker locks vault (zeros VEK, clears session) after configurable timeout (default 15 min). Also locks on browser idle detection.
8. **Audit on recovery use**: Recovery unlock triggers server audit via signed command (B-017).

### 2.4 Residual Risks (Accepted in v1)

| Risk | Mitigation | Status |
|------|------------|--------|
| Malicious extension update | Code signing, reproducible builds, user verifies hash | Documented |
| Compromised content script exfiltrates filled credentials | Short autofill timeout, user sees filled fields | Accepted |
| Replay of old sync data | Server validates `sync_version` monotonic increase | Implemented |
| Device key not hardware-bound on Linux | Linux keyring depends on user session; CNG on Windows can use TPM | Documented |
| CVK rotation not implemented on member removal | Admin warned; v2 will rotate | Known limitation |
| `externally_connectable` in manifest for local dev | Production build strips this key | Build config |

## 3. Function-to-Spec Mapping Table

### 3.1 `internal/server/api/vault.go`

| Function | Spec Section | Status | Notes |
|----------|--------------|--------|-------|
| `validateArgon2Params` | 1.2.2 | **matches** | Enforces argon2id, memory >= 64 MiB, iterations >= 3 |
| `listVaultHeaders` | 3.1, 5 | **updated** | Returns personal + client vault headers separately |
| `createVaultHeader` | 1.2.4, 1.2.5, 1.2.6, 3.1, 5 | **updated** | Creates personal or client vault header with new schema |
| `getVaultHeader` | 3.1, 5 | **updated** | Returns personal or client vault header |
| `listVaultItems` | 3.2, 5 | **updated** | Validates AAD version 2 for new items |
| `createVaultItem` | 3.2, 5 | **updated** | Requires AAD version 2, client_id for shared items |
| `syncVault` | 1.2.6, 4.3, 5 | **updated** | Handles both personal and client vault headers |
| `auditRecoveryUse` | 1.2.5, 7 | **matches** | Records audit entry `vault.recovery_used` |
| `rotateVaultKeys` | 1.5 | **new** | Full vault key rotation endpoint |
| `createClientVault` | 1.2.8 | **new** | Creates shared Client vault |
| `rotateClientVaultCVK` | 1.6 | **new** | CVK rotation on member removal |

### 3.2 `extension/src/shared/crypto/index.ts`

| Function | Spec Section | Status | Notes |
|----------|--------------|--------|-------|
| `randomBytes` | 1.2.1, 1.2.4, 1.2.5, 1.2.6, 1.2.7 | **matches** | Uses `sodium.randombytes_buf` |
| `generateTOTP` | - | **matches** | RFC 6238 TOTP, not part of key hierarchy |
| `generateDeviceKey` | 1.2.1 | **matches** | Returns 32 bytes |
| `generateRecoveryKey` | 1.2.5 | **matches** | Returns 32 bytes |
| `generateMasterKeySalt` | 1.2.2 | **matches** | Returns 32 bytes |
| `generateRecoverySalt` | 1.2.5 | **new** | Returns 32 bytes |
| `generateNonce` | 1.2.3, 1.2.4, 1.2.5, 1.2.6, 1.2.7 | **matches** | Returns 24 bytes for XChaCha20 |
| `deriveMasterKey` | 1.2.2 | **updated** | Argon2id(password, salt, t=3, m=64 MiB, p=4, 32 bytes); NO device_key |
| `deriveRecoveryMasterKey` | 1.2.7 | **updated** | Argon2id(recovery_key, recovery_salt, t=3, m=64 MiB, p=4, 32 bytes); NO device_key |
| `deriveHKDF` | 1.2.3 | **new** | HKDF-SHA256 with configurable info |
| `deriveVEKWrapKey` | 1.2.4 | **new** | HKDF-SHA256(master_key, info="ruru-vek-wrap-v1"||vault_type||vault_id) |
| `deriveRecoveryVEKWrapKey` | 1.2.7 | **new** | HKDF-SHA256(recovery_master_key, info="ruru-vek-wrap-v1"||vault_type||vault_id) |
| `generateX25519KeyPair` | 1.2.6 | **new** | Returns {publicKey, privateKey} |
| `wrapX25519PrivateKey` | 1.2.6 | **new** | Wraps X25519 private key with VEK wrap key |
| `unwrapX25519PrivateKey` | 1.2.6 | **new** | Unwraps X25519 private key with VEK wrap key |
| `sealCVK` | 1.2.8 | **new** | crypto_box_seal CVK with recipient X25519 public key |
| `openCVK` | 1.2.8 | **new** | crypto_box_seal_open with recipient X25519 private key |
| `encrypt` / `decrypt` | 1.3 | **matches** | XChaCha20-Poly1305 with AAD; validates key/nonce sizes |
| `wrapKey` / `unwrapKey` | 1.2.4, 1.2.5, 1.2.6, 1.2.7 | **matches** | Encrypts key with wrapping key + AAD; returns nonce || ciphertext |
| `encryptItem` | 1.2.9, 1.3 | **updated** | Generates IEK, encrypts item JSON with IEK + AAD (`tenant_id:client_id:item_id:field_name`), wraps IEK with VEK/CVK + same AAD |
| `decryptItem` | 1.2.9, 1.3 | **updated** | Unwraps IEK with VEK/CVK + AAD, decrypts ciphertext with IEK + AAD |
| `vaultHeaderToJSON` / `vaultHeaderFromJSON` | 3.1 | **updated** | Serialization for personal and client vault headers |
| `vaultItemToJSON` / `vaultItemFromJSON` | 3.2 | **updated** | Serialization with client_id and aad_version |
| `bytesToBase64` / `base64ToBytes` | - | **matches** | Encoding helpers |
| `bytesToHex` / `hexToBytes` | - | **matches** | Encoding helpers |
| `base32Encode` / `base32Decode` | 1.2.5 | **matches** | Recovery key display/entry |
| `timingSafeEqual` | - | **matches** | Constant-time comparison |
| `zeroBytes` | 1.2.2, 1.2.3, 1.2.4, 1.2.5, 1.2.7 | **matches** | Clears sensitive buffers |

### 3.3 `extension/src/background/index.ts`

| Function | Spec Section | Status | Notes |
|----------|--------------|--------|-------|
| `handleMessage` / message routing | 2.1 | **matches** | Validates `sender.id === chrome.runtime.id`; restricts sensitive ops to extension pages |
| `isExtensionPage` / `isValidSender` | 2.1, 2.3 | **matches** | Checks `sender.url.startsWith(chrome.runtime.getURL(''))` and `sender.id` |
| `getStatus` | 2.1 | **matches** | Returns lock state, vault header ID, item count |
| `loginPassword` / `beginSSO` / `completeSSO` | 2.1, 4.1 | **matches** | Auth with server, saves tokens in memory, fetches vault headers |
| `logout` | 2.1 | **matches** | Locks vault, clears session, clears tokens |
| `unlockVault` | 1.2.2, 1.2.4, 4.1 | **updated** | Derives master key (no device_key), derives HKDF VEK wrap key, unwraps VEK, loads items |
| `unlockWithRecoveryKey` | 1.2.7, 7 | **updated** | Derives recovery master key (no device_key), derives HKDF recovery VEK wrap key, unwraps VEK, audits recovery use |
| `lockVault` / `checkAutoLock` / `checkIdleLock` | 2.3, 2.4 | **matches** | Zeros VEK, clears session, auto-lock on timeout/idle |
| `getItems` | 3.2 | **updated** | Returns decrypted items from memory with optional search/type filter |
| `addItem` | 1.2.9, 3.2 | **updated** | Generates IEK via `encryptItem` with new AAD format, caches locally, increments sync_version |
| `updateItem` | 1.2.9, 3.2 | **updated** | Decrypts current, merges changes, re-encrypts with new IEK, new AAD format, increments sync_version |
| `deleteItem` | 3.2 | **matches** | Soft delete (sets deleted_at), increments sync_version |
| `syncVaultData` | 4.3 | **updated** | Pushes local changes, pulls server changes, merges (last writer wins), updates cache |
| `changeMasterPassword` | 1.4 | **updated** | Verifies current password, derives new master key with new salt, re-wraps VEK, X25519 private key, preserves recovery_wrapped_vek, syncs header |
| `rotateVaultKeys` | 1.5 | **new** | Full vault key rotation: new salts, new VEK, new X25519 keypair, re-encrypt all items |
| `getVaultHeadersList` | 3.1 | **updated** | Fetches personal and client vault headers from server |
| `createVault` | 1.2.1, 1.2.2, 1.2.4, 1.2.5, 3.1 | **updated** | Generates device key, master key salt, recovery salt, VEK, X25519 keypair, wraps VEK with HKDF-stretched master key, wraps X25519 private key, wraps VEK with recovery key, creates header via API |
| `createClientVault` | 1.2.8 | **new** | Creates shared Client vault, wraps CVK for each member with their X25519 public key |
| `getTOTPCode` | - | **matches** | Generates TOTP from secret |
| `generatePassword` | - | **matches** | Client-side password generator |
| `createSecureSendLink` | - | **differs** | Placeholder; spec does not cover secure send |
| `getCredentialsForOrigin` (content script → background) | 2.1, 2.2 | **matches** | Only allowed from content scripts; matches exact origin |
| `saveCredentialForOrigin` (content script → background) | 2.1, 2.2 | **matches** | Only allowed from content scripts; validates URL origin matches sender origin |

---

*End of document.*