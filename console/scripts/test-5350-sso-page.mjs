// SPDX-License-Identifier: AGPL-3.0-only
// The SSO page must keep its client ID field label so admins can enter the
// client_id registered with their identity provider. Fails if the label is
// removed or renamed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'SettingsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// --- SSO client ID field label -----------------------------------------------

assert.match(
  content,
  /Client Application ID/,
  'SettingsPage.svelte SSO page must have a client ID field label',
);

assert.match(
  content,
  /id="oidc-app-id"/,
  'SettingsPage.svelte SSO page must have a client ID input id',
);

console.log('test-5350-sso-page: PASS');
