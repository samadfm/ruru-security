// SPDX-License-Identifier: AGPL-3.0-only
// Unit tests for console client-side vault crypto: personal vault creation,
// master password & recovery key unlock, AAD-bound item encrypt/decrypt,
// encrypted Ruru JSON export/import round-trip, and memory zeroing.
import assert from 'node:assert/strict';
import {
  createPersonalVaultCrypto,
  decryptRuruExport,
  decryptVaultItem,
  encryptRuruExport,
  encryptVaultItem,
  unlockVaultWithMasterPassword,
  unlockVaultWithRecoveryKey,
  zeroBytes,
} from '../src/lib/vault/crypto.ts';

async function main() {
  const masterPw = 'Correct-Horse-Battery-Staple-2026!';
  // Use 100_000 iterations in test for speed while still validating minimum >= 100_000.
  const bundle = await createPersonalVaultCrypto(masterPw, 'test-device-1', 100_000);
  assert.strictEqual(bundle.payload.vault_type, 'personal');
  assert.strictEqual(bundle.vek.length, 32);
  assert.ok(bundle.recoveryKeyFormatted.includes('-'));

  // Wrong master password fails.
  await assert.rejects(
    () => unlockVaultWithMasterPassword(bundle.payload, 'Wrong-Password-123456'),
    /Incorrect master password/,
  );

  // Correct master password unwraps identical VEK.
  const vekFromMaster = await unlockVaultWithMasterPassword(bundle.payload, masterPw);
  assert.deepStrictEqual(vekFromMaster, bundle.vek);

  // Recovery key unwraps identical VEK.
  const vekFromRecovery = await unlockVaultWithRecoveryKey(bundle.payload, bundle.recoveryKeyFormatted);
  assert.deepStrictEqual(vekFromRecovery, bundle.vek);

  // Encrypt & decrypt an item with AAD binding.
  const tenantId = '11111111-1111-4111-8111-111111111111';
  const clientId = '';
  const itemId = '22222222-2222-4222-8222-222222222222';
  const payload = {
    name: 'Cloud Console',
    folder: 'Infrastructure',
    favourite: true,
    username: 'admin@acme.nz',
    password: 'UltraSecretValue#99',
    url: 'https://cloud.acme.nz',
    totp_secret: 'JBSWY3DPEHPK3PXP',
    notes: 'Primary login',
  };
  const enc = await encryptVaultItem(bundle.vek, tenantId, clientId, itemId, payload);
  assert.strictEqual(enc.aad_version, 2);
  assert.ok(!enc.ciphertext.includes('UltraSecretValue'));

  const dec = await decryptVaultItem(
    bundle.vek,
    tenantId,
    clientId,
    itemId,
    enc.ciphertext,
    enc.nonce,
    enc.wrapped_key,
  );
  assert.deepStrictEqual(dec, payload);

  // Cross-tenant, cross-client, or cross-item AAD mismatch MUST fail decryption.
  await assert.rejects(() =>
    decryptVaultItem(bundle.vek, '99999999-9999-4999-8999-999999999999', clientId, itemId, enc.ciphertext, enc.nonce, enc.wrapped_key),
  );
  await assert.rejects(() =>
    decryptVaultItem(bundle.vek, tenantId, '33333333-3333-4333-8333-333333333333', itemId, enc.ciphertext, enc.nonce, enc.wrapped_key),
  );
  await assert.rejects(() =>
    decryptVaultItem(bundle.vek, tenantId, clientId, '44444444-4444-4444-8444-444444444444', enc.ciphertext, enc.nonce, enc.wrapped_key),
  );

  // Encrypted Ruru JSON export/import round-trip.
  const encExport = await encryptRuruExport(
    [
      {
        id: itemId,
        tenant_id: tenantId,
        client_id: clientId,
        vault_header_id: 'hdr-1',
        type: 'password',
        payload,
        sync_version: 1,
        created_at: '2026-12-30T00:00:00Z',
        updated_at: '2026-12-30T00:00:00Z',
      },
    ],
    'Export-Passphrase-2026!',
    100_000,
  );
  assert.strictEqual(encExport.encrypted, true);
  assert.ok(!JSON.stringify(encExport).includes('UltraSecretValue'));

  await assert.rejects(
    () => decryptRuruExport(encExport, 'Wrong-Export-Passphrase!'),
    /Could not decrypt export file/,
  );
  const plainExport = await decryptRuruExport(encExport, 'Export-Passphrase-2026!');
  assert.strictEqual(plainExport.items.length, 1);
  assert.strictEqual(plainExport.items[0].name, 'Cloud Console');
  assert.strictEqual(plainExport.items[0].password, 'UltraSecretValue#99');

  // zeroBytes wipes VEK buffer in place.
  zeroBytes(vekFromMaster);
  assert.ok(vekFromMaster.every((b) => b === 0));
  zeroBytes(vekFromRecovery);
  zeroBytes(bundle.vek);

  console.log('test-vault-crypto: PASS');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
