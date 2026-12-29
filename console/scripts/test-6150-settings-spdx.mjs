// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: SettingsPage.svelte first line is the SPDX comment.
// Fails if the SPDX comment is removed from console/src/pages/SettingsPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/SettingsPage.svelte'), 'utf8');

const firstLine = page.split('\n')[0];
assert.strictEqual(
  firstLine,
  '<!-- SPDX-License-Identifier: AGPL-3.0-only -->',
  'SettingsPage.svelte first line must be the SPDX comment'
);

console.log('test-6150-settings-spdx: PASS');
