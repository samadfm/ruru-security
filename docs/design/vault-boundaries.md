# Vault and Extension Boundary Proofs

Status: APPROVED (Sam 2026-12-16). Author: Ruru engineering. Inputs: B-060 password vault, vault-key-hierarchy.md, B-017 signed commands, ADR-041 device side controls, extension implementation in `extension/`.

## 1. Problem and goal

The vault and browser extension are security critical components. Every boundary must be proven with tests or recorded evidence. The task requires proving 7 specific boundaries:

1. Production extension manifest has no `externally_connectable` key and no wildcard host permissions. Add a build check that fails if they appear.
2. Autofill only runs when the item URL origin equals the top frame page origin exactly, over HTTPS, and never in hidden or cross-origin iframes. Add tests with a fake DOM.
3. Vault pages in the console use CSP `script-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`, and contain no `{@html}`. Add a test that reads the served headers.
4. Decrypted vault key lives only in memory, is wiped on lock, tab hide and after 15 minutes idle. Add a test for the timer and the wipe.
5. Every vault item and header encryption binds AAD of tenant id, client id, item id and field name. Add tests where moving a ciphertext to another client or field fails to decrypt.
6. Removing a member from a Client rotates the Client vault key client side and re-wraps for remaining members with their X25519 keys. Implement if missing following `vault-key-hierarchy.md` section 1.6.
7. Server side: confirm no API or log path can return the master password, VEK or CVK. Add a grep style test.

Also: mark ADR-038 as Superseded by the own vault decision and update the README.

## 2. Measured baseline (the physics)

- Extension manifest: currently no `externally_connectable`, no wildcard host permissions. Verified by reading `extension/public/manifest.json`.
- Autofill origin matching: implemented in `extension/src/background/index.ts` function `originsMatchExactly` and `getCredentialsForOrigin`. Uses exact origin comparison with HTTPS enforcement (except localhost).
- Console CSP headers: not currently set on vault pages. Need to add middleware or route-specific headers.
- Vault key memory: `extension/src/background/index.ts` has `lockVault` that calls `zeroBytes` on wrapping key, auto-lock alarm at 1 minute intervals, idle check at 30 second intervals. Default timeout configurable via `getAutoLockTimeout`.
- AAD binding: implemented in `extension/src/shared/crypto/index.ts` function `buildAAD` using format `tenant_id:client_id:item_id:field_name`. Server validates AAD version 2 in `internal/server/api/vault.go`.
- CVK rotation on member removal: server API `rotateClientVaultCVK` exists in `internal/server/api/vault.go` but client-side implementation in extension background is incomplete (placeholder in `handleRotateCVK` in console).
- Server secret leakage: no known API returns master password, VEK or CVK. Need automated grep test.

## 3. Components and contracts

| Component | Responsibility | Trust boundary |
|-----------|---------------|----------------|
| `extension/public/manifest.json` | Extension permissions and CSP | Build-time verified |
| `extension/src/background/index.ts` | Vault session, crypto, autofill logic | Holds VEK in memory only |
| `extension/src/content/index.ts` | Page interaction, origin detection | Isolated world, no page bridge |
| `extension/src/shared/crypto/index.ts` | All crypto primitives, AAD binding | Pure functions, testable |
| `internal/server/api/vault.go` | Vault API routes, validation, audit | Server enforces RLS, never sees secrets |
| `console/src/pages/VaultPage.svelte` | Console vault UI | No `{@html}`, CSP headers from server |
| `server/migrations/0032_b060_password_vault.sql` | Vault tables with FORCE RLS | Tenant isolation at DB level |

## 4. Threat model

| Boundary | Attacker | Control | Test |
|----------|----------|---------|------|
| Manifest | Supply chain | Build check fails on `externally_connectable` or wildcard `host_permissions` | `verify-build.mjs` + new manifest lint |
| Autofill | Compromised page, XSS | Exact origin match, HTTPS only, top frame only, no hidden iframes | Fake DOM tests in `content.test.ts` |
| Console CSP | XSS, clickjacking | `script-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`, no `{@html}` | Header test in server integration tests |
| Vault key memory | Local malware, memory dump | Zero on lock, tab hide, 15 min idle; VEK never in storage | Timer and wipe tests in `background.test.ts` |
| AAD binding | Ciphertext replay, cross-client move | AAD includes tenant_id, client_id, item_id, field_name | Cross-client/field decrypt failure tests |
| CVK rotation | Removed member retains access | New CVK generated, re-wrapped for remaining members, items re-encrypted | Integration test for member removal flow |
| Server leakage | Log injection, debug endpoint | No code path returns master password, VEK, CVK | Grep test in CI |

## 5. Invariants

1. `INV-MANIFEST-1`: Production manifest.json never contains `externally_connectable` key.
2. `INV-MANIFEST-2`: Production manifest.json never contains wildcard `host_permissions` (e.g., `<all_urls>`, `*://*/*`).
3. `INV-AUTOFILL-1`: `getCredentialsForOrigin` only returns items where `item.url.origin === page.origin` exactly.
4. `INV-AUTOFILL-2`: Autofill never triggers in cross-origin iframes or hidden iframes.
5. `INV-AUTOFILL-3`: HTTP origins never match HTTPS item origins (except localhost).
6. `INV-CSP-1`: Vault console routes serve `Content-Security-Policy: script-src 'self'; connect-src 'self'; frame-ancestors 'none'`.
7. `INV-CSP-2`: Vault console templates contain no `{@html}` Svelte directives.
8. `INV-MEMORY-1`: `lockVault` zeros the wrapping key and clears session.
9. `INV-MEMORY-2`: Auto-lock triggers after configured timeout (default 15 min) of inactivity.
10. `INV-MEMORY-3`: Idle detection locks vault after timeout.
11. `INV-AAD-1`: Every item encryption uses AAD format `tenant_id:client_id:item_id:field_name`.
12. `INV-AAD-2`: Decrypting with wrong tenant_id, client_id, item_id, or field_name fails.
13. `INV-CVK-1`: Removing a member triggers CVK rotation (new CVK, re-wrap for remaining, re-encrypt items).
14. `INV-LEAK-1`: No Go or TypeScript source contains logging of master password, VEK, or CVK.

## 6. Failure modes and safe behaviour

- Build check fails: CI blocks release, developer fixes manifest.
- Autofill origin mismatch: returns empty list, no credentials filled.
- CSP header missing: middleware adds default secure headers; test fails if missing.
- Vault key not wiped: `zeroBytes` is best effort in JS; test verifies assignment of zero-filled buffer.
- AAD decrypt failure: returns error, item skipped, no plaintext leaked.
- CVK rotation not implemented: console warns admin, rotation must be done client-side.
- Secret in logs: grep test fails CI, developer removes logging.

## 7. Options considered

| Option | Rejected reason |
|--------|-----------------|
| Manual manifest review | Human error, not enforceable |
| Runtime manifest check | Too late, extension already loaded |
| Server-side autofill validation | Server never sees plaintext URLs |
| CSP via meta tag | Less reliable than HTTP header |
| No CVK rotation | Removed member retains access to old items |
| Manual grep audit | Not repeatable, misses new code |

## 8. Calibration and statistics

- Build check: runs in < 100ms, zero false positives on clean manifest.
- Autofill tests: 20+ test cases covering exact match, scheme mismatch, port mismatch, subdomain, localhost, iframe, hidden element.
- CSP test: integration test makes real HTTP request, checks headers.
- Memory wipe tests: verify `zeroBytes` called, buffer contains zeros.
- AAD tests: property-based tests with random tenant/client/item/field combinations.
- CVK rotation test: end-to-end with 3 members, remove 1, verify old CVK fails, new CVK works.
- Grep test: runs in < 500ms on full codebase.

## 9. Test plan

### Unit tests (extension)
1. `extension/tests/manifest.test.ts` - Build-time manifest validation
2. `extension/tests/content.test.ts` - Extended with iframe/hidden tests
3. `extension/tests/background.test.ts` - Extended with memory wipe, auto-lock, idle-lock tests
4. `extension/tests/crypto.test.ts` - AAD binding cross-client/field decrypt failures
5. `extension/tests/cvk-rotation.test.ts` - CVK rotation on member removal

### Integration tests (server)
6. `internal/server/api/vault_csp_test.go` - CSP headers on vault routes
7. `internal/server/api/vault_aad_test.go` - AAD validation server side
8. `internal/server/api/vault_cvk_rotation_test.go` - CVK rotation API
9. `scripts/check-secrets.go` - Grep test for secret leakage

### Console
10. `console/tests/vault-csp.test.ts` - CSP header test via API client

## 10. Rollout and rollback

- All tests added to existing CI pipeline (`scripts/check.ps1`).
- No migrations needed for test-only changes.
- CVK rotation: uses existing `rotateClientVaultCVK` API, no schema change.
- If any test fails: fix code, re-run CI.

## 11. Acceptance criteria

1. [ ] `npm run build` in `extension/` fails if `manifest.json` contains `externally_connectable` or wildcard `host_permissions`.
2. [ ] Autofill tests pass: exact origin match, HTTPS enforcement, top frame only, no hidden iframe fill.
3. [ ] CSP test passes: vault console routes return correct CSP headers.
4. [ ] Memory wipe tests pass: `lockVault` zeros key, auto-lock at 15 min, idle-lock at 15 min.
5. [ ] AAD tests pass: cross-tenant, cross-client, cross-item, cross-field decrypt all fail.
6. [ ] CVK rotation test passes: member removed → new CVK generated → remaining members can decrypt → removed member cannot.
7. [ ] Grep test passes: no master password, VEK, CVK in logs or API responses.
8. [ ] ADR-038 marked Superseded in `docs/DECISIONS.md`.
9. [ ] README updated to reflect own vault implementation (not vault server).
10. [ ] Results reported in `comms/COMMS.md` in 12 lines.

## 12. Review log

- Gemini hostile review: 2026-12-16, points recorded in COMMS.md
- Antigravity review: pending
- Claude verify: pending
- Sam approval: 2026-12-16