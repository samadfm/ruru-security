# Ruru Password Vault Browser Extension

The browser extension is a **Preview feature**, off by default. The installation Owner enables it in **Settings → Browser extension**.

It is published first for Microsoft Edge. Managed Windows devices can receive it through the Edge enterprise policy. A Chrome Web Store listing will follow.

Manifest V3 browser extension for Microsoft Edge (and Google Chrome) that provides zero-knowledge password vault integration with the Ruru platform.

## Architecture

### Components

| Component | Location | Description |
|-----------|----------|-------------|
| Background Service Worker | `src/background/index.ts` | Core logic: authentication, vault session, sync, crypto |
| Content Script | `src/content/index.ts` | Login form detection, autofill, save prompts |
| Popup UI | `src/popup/index.tsx` | User interface for vault access |
| Options Page | `src/options/index.tsx` | Settings: server address, auto-lock, permissions |
| In-page Script | `src/shared/inpage.ts` | Secure message bridge to page context |
| Shared Crypto | `src/shared/crypto/index.ts` | XChaCha20-Poly1305, Argon2id (libsodium-wrappers) |
| Shared API | `src/shared/api/client.ts` | Server communication, session management |

### Data Flow

```
┌─────────────┐     ┌──────────────┐     ┌────────────────┐
│   Popup     │────▶│  Background  │────▶│  Ruru Server   │
│   (UI)      │     │  (Service    │     │  (API v1)      │
└─────────────┘     │   Worker)    │     └────────────────┘
       ▲            └──────┬───────┘            ▲
       │                   │                    │
       │            ┌──────▼───────┐            │
       └───────────▶│  Content     │            │
                    │  Script      │            │
                    │  (Autofill)  │            │
                    └──────────────┘            │
                           │                    │
                    ┌──────▼───────┐            │
                    │  In-page     │            │
                    │  Script      │            │
                    └──────────────┘            │
```

## Cryptography

The extension uses the **exact same encryption format** as the Go implementation:

### Key Derivation

- **Master Key**: Argon2id(master_password || device_key, salt, t=3, m=64MiB, p=4, 32 bytes)
- **Recovery Master Key**: Argon2id(recovery_key || device_key, "ruru-recovery-v1" || device_key, same params)
- **Device Key**: 32 random bytes, stored in chrome.storage.local (encrypted by OS)

### Encryption

- **Algorithm**: XChaCha20-Poly1305 (libsodium-wrappers)
- **Nonce**: 24 random bytes per encryption
- **Key Wrapping**: nonce || ciphertext (nonce prepended)
- **Item Encryption**: Per-item key (32 bytes) wrapped with VEK

### Vault Header Structure

```typescript
interface VaultHeader {
  id: string;
  version: 1;
  user_id: string;
  client_id: string;           // empty for personal vault
  device_key_id: string;
  argon2_params: Argon2Params; // {time: 3, memory: 65536, threads: 4, keylen: 32}
  master_key_salt: Uint8Array; // 32 bytes
  vek_nonce: Uint8Array;       // 24 bytes
  wrapped_vek: Uint8Array;     // VEK wrapped with master key
  recovery_wrapped_vek?: Uint8Array;
  wrapped_cvks: Record<string, Uint8Array>; // member -> CVK wrapped with member VEK
  sync_version: number;
}
```

### Shared Test Vectors

Both Go and TypeScript implementations test against identical vectors in:
- `internal/passwordvault/crypto_test.go` (Go)
- `extension/tests/test_vectors.ts` (TypeScript)

Test vectors cover:
- Argon2id master key derivation
- Argon2id recovery key derivation
- XChaCha20-Poly1305 encrypt/decrypt
- Key wrap/unwrap
- Item encryption (password, card, identity, TOTP)

## Features

### Authentication

1. **Password + TOTP**: Direct authentication to Ruru server
2. **Client SSO**: OIDC/SAML via server-initiated flow
3. **Session Management**: JWT access tokens with CSRF protection
4. **Auto-lock**: Configurable timeout (default 15 minutes)

### Vault Operations

- **Unlock**: Master password → derive master key → unwrap VEK → decrypt items
- **Lock**: Zero VEK in memory, clear session
- **Sync**: Bidirectional pull/push with sync_version conflict resolution
- **Recovery**: Recovery key (base32) + device key → derive master key → unwrap VEK

### Autofill

- **Domain Matching**: Registered domain (eTLD+1), never substring
- **Frame Restriction**: Top frame or same-site frames only
- **Field Detection**: Heuristic username/password field detection
- **Save Prompt**: Appears after successful form submission
- **Never List**: Per-domain opt-out stored locally

### Popup Interface

- **Search**: Filter by title, username, URL, notes
- **Copy**: Username/password/TOTP with 30-second clipboard clear
- **TOTP**: Real-time code generation (otplib)
- **Add/Edit**: Modal with type-specific fields
- **Password Generator**: Configurable length, character sets
- **Shared Collections**: Client-scoped vaults with member wrapping

### Security

| Control | Implementation |
|---------|----------------|
| Decrypted data | Only in background service worker memory |
| Content script | Never receives decrypted secrets |
| Fill targets | Top frame, same-site, exact domain match |
| CSP | `script-src 'self' 'wasm-unsafe-eval'; object-src 'self'; worker-src 'self' blob:` |
| Permissions | `activeTab` by default, `<all_urls>` only when autofill enabled |
| Remote code | None - all code bundled |
| Message passing | `sender.origin` and `sender.id` validation |

## Development

### Prerequisites

- Node.js 20+
- npm 10+

### Setup

```bash
cd extension
npm install
```

### Build

```bash
# Production build
npm run build

# Development with watch
npm run dev
```

Output: `extension/dist/` (load as unpacked extension)

### Test

```bash
# Run tests
npm run test

# Watch mode
npm run test:watch

# With coverage
npm run test -- --coverage
```

### Lint & Format

```bash
npm run lint
npm run format
npm run check  # TypeScript type check
```

## Deployment

### Edge Add-ons (primary) and Chrome Web Store

The extension is published first to the Microsoft Edge Add-ons store. A Chrome Web Store listing will follow.

1. Run `npm run build`
2. Zip `extension/dist/` contents
3. Submit to store

### Enterprise (MSP Forced Install)

Managed Windows devices receive the extension through the Edge enterprise policy. The Ruru agent can also force-install via group policy for Chrome:

**Windows (Registry) — Edge (primary)**
```
HKLM\Software\Policies\Microsoft\Edge\ExtensionInstallForcelist
  1 = "EXTENSION_ID;https://edge.microsoft.com/extensionwebstorebase/v1/crx"
```

**Windows (Registry) — Chrome (when available)**
```
HKLM\Software\Policies\Google\Chrome\ExtensionInstallForcelist
  1 = "EXTENSION_ID;https://clients2.google.com/service/update2/crx"
```

**Linux (/etc/opt/chrome/policies/managed/)**
```json
{
  "ExtensionInstallForcelist": ["EXTENSION_ID;https://clients2.google.com/service/update2/crx"]
}
```

### Development (Load Unpacked)

1. Open `chrome://extensions/` or `edge://extensions/`
2. Enable "Developer mode"
3. Click "Load unpacked"
4. Select `extension/dist/`

## Configuration

### Options Page Settings

| Setting | Storage Key | Default | Description |
|---------|-------------|---------|-------------|
| Server Address | `ruru_server_address` | - | Ruru server URL |
| Autofill Enabled | `ruru_autofill_enabled` | false | Enable form filling |
| Auto-lock Minutes | `ruru_auto_lock_minutes` | 15 | Inactivity timeout |
| Clipboard Clear | `ruru_clipboard_clear_seconds` | 30 | Clear copied secrets |

### Permissions

| Permission | Required | Purpose |
|------------|----------|---------|
| `storage` | Yes | Encrypted vault cache, settings |
| `activeTab` | Yes | Current tab autofill |
| `scripting` | Yes | Inject content script |
| `clipboardWrite` | Yes | Copy to clipboard |
| `clipboardRead` | Yes | Clear clipboard |
| `alarms` | Yes | Auto-lock timer |
| `identity` | Optional | SSO flow |
| `<all_urls>` | Optional | Autofill on any site (user-enabled) |

## API Reference

### Background Message Types

| Type | Direction | Payload | Response |
|------|-----------|---------|----------|
| `GET_STATUS` | → | - | `{locked, vaultHeaderId, itemCount}` |
| `LOGIN_PASSWORD` | → | `{serverAddress, email, password, totpCode?}` | `{success, vaultHeaders}` |
| `BEGIN_SSO_LOGIN` | → | `{serverAddress}` | `{challengeId, challenge}` |
| `COMPLETE_SSO_LOGIN` | → | `{serverAddress, payload}` | `{success, vaultHeaders}` |
| `LOGOUT` | → | - | `{success}` |
| `UNLOCK_VAULT` | → | `{masterPassword, vaultType, clientId?}` | `{success, vaultHeaderId, items}` |
| `UNLOCK_WITH_RECOVERY_KEY` | → | `{recoveryKey, vaultType, clientId?}` | `{success, vaultHeaderId, items}` |
| `LOCK_VAULT` | → | - | `{success}` |
| `GET_ITEMS` | → | `{search?, typeFilter?}` | `{success, items: DecryptedItem[]}` |
| `ADD_ITEM` | → | `{vaultHeaderId, type, title, itemData}` | `{success, item}` |
| `UPDATE_ITEM` | → | `{vaultHeaderId, itemId, title?, itemData?}` | `{success, item}` |
| `DELETE_ITEM` | → | `{vaultHeaderId, itemId}` | `{success, deleted}` |
| `SYNC_VAULT` | → | `{forceFull?}` | `{success, pushedCount, pulledCount}` |
| `CHANGE_MASTER_PASSWORD` | → | `{vaultHeaderId, currentPassword, newPassword}` | `{success}` |
| `GET_VAULT_HEADERS` | → | - | `{success, headers}` |
| `CREATE_VAULT` | → | `{vaultType, clientId?}` | `{success, vaultHeader, recoveryKey}` |
| `SET_AUTO_LOCK` | → | `{minutes}` | `{success}` |
| `GET_AUTO_LOCK` | → | - | `{minutes}` |
| `GET_TOTP` | → | `{secret}` | `{success, code}` |
| `GENERATE_PASSWORD` | → | `{options}` | `{success, password}` |
| `SECURE_SEND` | → | `{itemId, expiresHours}` | `{success, url, expiresAt}` |

### Content Script Messages

| Type | Direction | Payload | Response |
|------|-----------|---------|----------|
| `AUTOFILL_CREDENTIAL` | ← | `{itemId}` | `{success}` |
| `TOGGLE_AUTOFILL` | ← | `{enabled}` | `{success}` |
| `GET_PAGE_CREDENTIALS` | ← | - | `{success, credentials}` |

## Testing

### Crypto Tests

Run shared test vectors against both implementations:

```bash
# Go
cd internal/passwordvault
go test -v -run TestSharedVectors

# TypeScript
cd extension
npm run test -- tests/test_vectors.ts
```

### Integration Tests

1. Start Ruru server locally
2. Build extension: `npm run build`
3. Load unpacked in Chrome
4. Sign in, unlock vault, test autofill on test page

### Security Tests

- Tenant isolation: Verify user A cannot access user B's vault
- Role checks: MSP admin cannot access personal vaults
- Step-up: Vault creation requires passkey confirmation
- Replay: Old sync_version rejected
- Auto-lock: Vault locks after timeout
- Clipboard: Secrets cleared after 30 seconds

## Troubleshooting

### Common Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| "Device key not found" | Device not enrolled | Enroll device via Ruru agent/tray |
| "Invalid master password" | Wrong password or device key mismatch | Verify password, re-enroll device |
| Autofill not working | Permissions not granted | Enable autofill in options, grant host permission |
| Sync fails | Network or auth issue | Check server address, re-authenticate |
| TOTP codes wrong | Time sync | Ensure system clock is accurate |

### Debugging

```bash
# Enable verbose logging
# In background console (chrome://extensions > service worker)
localStorage.setItem('ruru_debug', 'true')

# View storage
# In popup/options console
chrome.storage.local.get(null, console.log)
```

## Security Considerations

1. **Master password never leaves device** - Only derived keys used
2. **Server stores only ciphertext** - Zero knowledge
3. **Device binding** - Vault tied to device key in OS keyring
4. **Recovery key** - Owner-held, shown once at creation
5. **Audit logging** - Recovery use recorded on server
6. **No all_urls by default** - User must explicitly enable autofill
7. **Content script isolation** - No access to decrypted data
8. **CSP strict** - No inline scripts, no eval (except wasm for libsodium)

## License

AGPL-3.0-or-later - See LICENSE file.