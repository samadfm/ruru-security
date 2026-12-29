// SPDX-License-Identifier: AGPL-3.0-only
// SettingsPage keeps the Send test email button and the test recipient input.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'SettingsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('id="smtp-test-to"'),
  'SettingsPage.svelte must keep the test email recipient input with id smtp-test-to',
);

assert.ok(
  content.includes('Send test email'),
  'SettingsPage.svelte must keep the Send test email button label',
);

assert.ok(
  content.includes('onclick={handleTestSMTP}'),
  'SettingsPage.svelte must keep the Send test email button action',
);

console.log('test-3520-settings-smtp-test-button: PASS.');
