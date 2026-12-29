// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for B-053 launch set items 1 (Health exemptions) and 2 (Client fields).

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const healthPage = read('src/pages/HealthPage.svelte');
const clientsPage = read('src/pages/ClientsPage.svelte');
const clientDetailPage = read('src/pages/ClientDetailPage.svelte');
const inputUi = read('src/lib/ui/Input.svelte');
const apiClient = read('src/lib/api.ts');

// Item 1: Health exemptions UI uses Exempt (never offers Ignore), Accepted risks register,
// 20+ character reason, max 90 days, and passkey step-up.
assert.match(healthPage, /Exempt/);
assert.match(healthPage, /Accepted risks/);
assert.match(healthPage, /createHealthExemption/);
assert.match(healthPage, /revokeHealthExemption/);
assert.match(healthPage, /minlength=\{20\}/);
assert.match(healthPage, /90 days \(maximum\)/);
assert.doesNotMatch(healthPage, />\s*Ignore\s*</);
assert.match(apiClient, /performPasskeyStepUp\('health\.exempt\.create'/);

// Item 2: Add Client and Client page forms expose all 5 Client fields with InfoTip tooltips.
assert.match(inputUi, /InfoTip/);
for (const [pageName, src] of [
  ['ClientsPage.svelte', clientsPage],
  ['ClientDetailPage.svelte', clientDetailPage],
]) {
  for (const label of [
    'Company name',
    'Contact person',
    'Contact email',
    'Support email',
    'Alert email',
  ]) {
    assert.ok(
      src.includes(`label="${label}"`),
      `${pageName} must render Input with label="${label}"`
    );
  }
  const tipCount = (src.match(/\btip="/g) ?? []).length;
  assert.ok(tipCount >= 6, `${pageName} expected InfoTip tip="..." on all 6 form fields, got ${tipCount}`);
}

console.log('test-b053-items-1-2: PASS');
