// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the notification settings page keeps its Send test button
// label so admins can send a test notification. Fails if the label is removed
// from the settings page source.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'SettingsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /<Button[^>]*>[\s\S]*\bSend test email\b[\s\S]*<\/Button>/,
  `${file} must keep the Send test button label on the notification settings page`,
);

console.log('test-4540-notification-test-button: PASS');
