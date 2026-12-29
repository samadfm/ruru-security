// SPDX-License-Identifier: AGPL-3.0-only
// The SSO settings page must keep its heading so admins can identify the
// MSP staff sign in card. Fails if the heading is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const settings = fs.readFileSync(path.join(root, 'src/pages/SettingsPage.svelte'), 'utf8');

assert.match(
  settings,
  /<Card heading="MSP staff sign in \(OpenID Connect \/ SSO\)">/,
  'SettingsPage.svelte must keep the SSO settings card heading'
);

console.log('test-4390-sso-heading: PASS');
