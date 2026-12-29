// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Antivirus page shows a Create policy button in plain words
// that opens the policy creation dialog. Removing the button or the dialog fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ProtectionAntivirusPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('>Create policy<') || content.includes('Create policy'),
  `${file} must show a Create policy button in plain words`,
);
assert.ok(
  content.includes('open={createOpen}'),
  `${file} must open the Create policy dialog`,
);
assert.ok(
  content.includes('<Modal'),
  `${file} must use the Modal dialog for creating a policy`,
);
assert.ok(
  content.includes('MODULE_CATALOG'),
  `${file} must list protection modules in the create policy dialog`,
);

console.log('test-6534-protection-antivirus-create-policy: PASS');
