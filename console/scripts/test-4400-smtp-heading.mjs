// SPDX-License-Identifier: AGPL-3.0-only
// The SMTP settings card must keep its heading so admins can identify the
// outbound email settings. Fails if the heading is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const settings = fs.readFileSync(path.join(root, 'src/pages/SettingsPage.svelte'), 'utf8');

assert.match(
  settings,
  /<Card heading="Email sending \(SMTP\)"/,
  'SettingsPage.svelte must keep the Email sending (SMTP) card heading'
);

console.log('test-4400-smtp-heading: PASS');
