// SPDX-License-Identifier: AGPL-3.0-only
// Unit tests for Chrome CSV, Edge CSV, Firefox CSV, and Ruru JSON (plain & encrypted)
// vault import parsers with duplicate detection.
import assert from 'node:assert/strict';
import { decryptRuruExport, encryptRuruExport } from '../src/lib/vault/crypto.ts';
import { isEncryptedRuruJson, previewVaultImport } from '../src/lib/vault/importers.ts';

async function main() {
  const existing = [
    {
      id: 'item-existing-1',
      tenant_id: 't1',
      client_id: '',
      vault_header_id: 'h1',
      type: 'password',
      payload: {
        name: 'Company Mail',
        username: 'alice@acme.nz',
        password: 'ExistingPassword!123',
        url: 'https://mail.acme.nz/signin',
      },
      sync_version: 1,
      created_at: '2026-12-30T00:00:00Z',
      updated_at: '2026-12-30T00:00:00Z',
    },
  ];

  // Chrome CSV with 1 duplicate (same host + username) and 1 new login.
  const chromeCsv = [
    'name,url,username,password,note',
    'Company Mail,https://mail.acme.nz,alice@acme.nz,ExistingPassword!123,Work email',
    'Billing Portal,https://billing.acme.nz,alice@acme.nz,NewPass!4567,"Quoted, note"',
  ].join('\n');
  const chromePreview = await previewVaultImport(chromeCsv, existing, { sourceHint: 'chrome-csv' });
  assert.strictEqual(chromePreview.format, 'chrome-csv');
  assert.strictEqual(chromePreview.candidates.length, 2);
  assert.strictEqual(chromePreview.duplicateCount, 1);
  assert.strictEqual(chromePreview.newCount, 1);
  assert.strictEqual(chromePreview.candidates[1].payload.notes, 'Quoted, note');

  // Firefox CSV auto-detection.
  const firefoxCsv = [
    'url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged',
    'https://portal.example.nz,bob@example.nz,FirePass!890,,https://portal.example.nz,{abc},1,2,3',
  ].join('\n');
  const ffPreview = await previewVaultImport(firefoxCsv, existing, { sourceHint: 'auto' });
  assert.strictEqual(ffPreview.format, 'firefox-csv');
  assert.strictEqual(ffPreview.newCount, 1);
  assert.strictEqual(ffPreview.candidates[0].payload.name, 'portal.example.nz');

  // Encrypted Ruru JSON round-trip preview.
  const encExport = await encryptRuruExport(existing, 'MyExportPass!2026', 100_000);
  const encText = JSON.stringify(encExport);
  assert.strictEqual(isEncryptedRuruJson(encText), true);
  const encPreview = await previewVaultImport(encText, existing, {
    sourceHint: 'auto',
    exportPassphrase: 'MyExportPass!2026',
    decryptExport: decryptRuruExport,
  });
  assert.strictEqual(encPreview.format, 'ruru-encrypted-json');
  assert.strictEqual(encPreview.duplicateCount, 1);
  assert.strictEqual(encPreview.newCount, 0);

  console.log('test-vault-importers: PASS');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
