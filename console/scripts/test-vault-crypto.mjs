// SPDX-License-Identifier: AGPL-3.0-only
// Cross-implementation and unit tests for console client-side vault crypto:
// 1. Decrypts a fixed Go passwordvault vector (go_to_ts_vector.json) in TypeScript.
// 2. Verifies Argon2id header truth (rejects non-argon2id, <64 MiB, <3 iterations).
// 3. Verifies wrong password, tampered ciphertext, wrong AAD, and zeroBytes wipe.
// 4. Verifies encrypted Ruru JSON export/import round-trip with Argon2id + XChaCha20-Poly1305.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  base64ToBytes,
  bytesToBase64,
  createPersonalVaultCrypto,
  decryptRuruExport,
  decryptVaultItem,
  encryptRuruExport,
  encryptVaultItem,
  parseAndValidateArgon2Params,
  unlockVaultWithMasterPassword,
  unlockVaultWithRecoveryKey,
  zeroBytes,
} from '../src/lib/vault/crypto.ts';

async function main() {
  // 1. Cross-implementation test: decrypt Go-produced vector in TypeScript.
  const vectorPath = path.resolve(
    import.meta.dirname,
    '../../internal/passwordvault/testdata/go_to_ts_vector.json',
  );
  const goVec = JSON.parse(fs.readFileSync(vectorPath, 'utf8'));
  assert.strictEqual(goVec.argon2_params.algorithm, 'argon2id');

  const goHeader = {
    device_key_id: goVec.device_key_id,
    argon2_params: goVec.argon2_params,
    master_key_salt: goVec.master_salt_b64,
    recovery_salt: goVec.recovery_salt,
    vek_nonce: goVec.vek_nonce,
    wrapped_vek: goVec.wrapped_vek,
    recovery_wrapped_vek: goVec.recovery_wrapped_vek,
  };

  // Correct master password unwraps exact Go VEK.
  const vekFromGoMaster = await unlockVaultWithMasterPassword(goHeader, goVec.master_password);
  assert.strictEqual(bytesToBase64(vekFromGoMaster), goVec.expected_vek_b64);

  // Recovery key unwraps exact Go VEK.
  const vekFromGoRecovery = await unlockVaultWithRecoveryKey(goHeader, goVec.recovery_code_formatted);
  assert.strictEqual(bytesToBase64(vekFromGoRecovery), goVec.expected_vek_b64);

  // Wrong master password fails on Go header.
  await assert.rejects(
    () => unlockVaultWithMasterPassword(goHeader, 'Wrong-Password-For-Go-Vector!'),
    /Incorrect master password/,
  );

  // Decrypt Go-encrypted item with AAD verification.
  const goDecrypted = await decryptVaultItem(
    vekFromGoMaster,
    goVec.tenant_id,
    goVec.client_id,
    goVec.item_id,
    goVec.ciphertext,
    goVec.nonce,
    goVec.wrapped_iek_b64,
  );
  assert.deepStrictEqual(goDecrypted, JSON.parse(goVec.expected_plaintext_json));

  // Tampered ciphertext bit flip MUST fail decryption.
  const tamperedBytes = base64ToBytes(goVec.ciphertext);
  tamperedBytes[0] ^= 0x01;
  await assert.rejects(() =>
    decryptVaultItem(
      vekFromGoMaster,
      goVec.tenant_id,
      goVec.client_id,
      goVec.item_id,
      bytesToBase64(tamperedBytes),
      goVec.nonce,
      goVec.wrapped_iek_b64,
    ),
  );

  // Wrong AAD (tenant, client, item ID) MUST fail decryption.
  await assert.rejects(() =>
    decryptVaultItem(
      vekFromGoMaster,
      '99999999-9999-4999-8999-999999999999',
      goVec.client_id,
      goVec.item_id,
      goVec.ciphertext,
      goVec.nonce,
      goVec.wrapped_iek_b64,
    ),
  );
  await assert.rejects(() =>
    decryptVaultItem(
      vekFromGoMaster,
      goVec.tenant_id,
      '88888888-8888-4888-8888-888888888888',
      goVec.item_id,
      goVec.ciphertext,
      goVec.nonce,
      goVec.wrapped_iek_b64,
    ),
  );
  await assert.rejects(() =>
    decryptVaultItem(
      vekFromGoMaster,
      goVec.tenant_id,
      goVec.client_id,
      '77777777-7777-4777-8777-777777777777',
      goVec.ciphertext,
      goVec.nonce,
      goVec.wrapped_iek_b64,
    ),
  );

  // 2. Argon2id parameter enforcement (truthful header, >= 64 MiB, >= 3 iterations).
  assert.throws(
    () => parseAndValidateArgon2Params({ algorithm: 'pbkdf2', memory: 67108864, iterations: 3, parallelism: 4, key_len: 32 }),
    /argon2id/,
  );
  assert.throws(
    () => parseAndValidateArgon2Params({ algorithm: 'argon2id', memory: 32 * 1024 * 1024, iterations: 3, parallelism: 4, key_len: 32 }),
    /64 MiB/,
  );
  assert.throws(
    () => parseAndValidateArgon2Params({ algorithm: 'argon2id', memory: 67108864, iterations: 2, parallelism: 4, key_len: 32 }),
    /at least 3/,
  );

  // 3. TS personal vault creation + encrypted Ruru JSON export/import round-trip.
  const bundle = await createPersonalVaultCrypto('Correct-Horse-Battery-Staple-2026!', 'test-device-1');
  assert.strictEqual(bundle.payload.argon2_params.algorithm, 'argon2id');
  assert.strictEqual(bundle.payload.argon2_params.memory, 64 * 1024 * 1024);
  assert.strictEqual(bundle.payload.argon2_params.iterations, 3);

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
  const enc = await encryptVaultItem(bundle.vek, '11111111-1111-4111-8111-111111111111', '', itemId, payload);
  assert.strictEqual(enc.aad_version, 2);
  assert.ok(!enc.ciphertext.includes('UltraSecretValue'));

  const encExport = await encryptRuruExport(
    [
      {
        id: itemId,
        tenant_id: '11111111-1111-4111-8111-111111111111',
        client_id: '',
        vault_header_id: 'hdr-1',
        type: 'password',
        payload,
        sync_version: 1,
        created_at: '2026-12-30T00:00:00Z',
        updated_at: '2026-12-30T00:00:00Z',
      },
    ],
    'Export-Passphrase-2026!',
  );
  assert.strictEqual(encExport.encrypted, true);
  assert.strictEqual(encExport.kdf.algorithm, 'argon2id');
  assert.ok(!JSON.stringify(encExport).includes('UltraSecretValue'));

  await assert.rejects(
    () => decryptRuruExport(encExport, 'Wrong-Export-Passphrase!'),
    /Could not decrypt export file/,
  );
  const plainExport = await decryptRuruExport(encExport, 'Export-Passphrase-2026!');
  assert.strictEqual(plainExport.items.length, 1);
  assert.strictEqual(plainExport.items[0].password, 'UltraSecretValue#99');

  // 4. Key zeroing on lock.
  zeroBytes(vekFromGoMaster);
  zeroBytes(vekFromGoRecovery);
  zeroBytes(bundle.vek);
  assert.ok(vekFromGoMaster.every((b) => b === 0));
  assert.ok(vekFromGoRecovery.every((b) => b === 0));
  assert.ok(bundle.vek.every((b) => b === 0));

  console.log('test-vault-crypto: PASS');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
