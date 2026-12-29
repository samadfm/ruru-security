// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the webhooks / notifications settings source keeps its Send
// test button label so admins can send a test delivery. Fails if the label is
// removed from the settings page source.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'SettingsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('Send test email'),
  `${file} must keep the Send test button label on the webhooks and notifications settings`,
);

console.log('test-5390-webhooks-test-button: PASS');
