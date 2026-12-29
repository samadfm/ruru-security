// SPDX-License-Identifier: AGPL-3.0-only
// The My account page must show the multi-factor authentication (MFA) label on
// the authenticator app card so users can find and manage their second factor.
// Fails if the MFA label is removed from the Account page.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/AccountPage.svelte'), 'utf8');

assert.match(
  pageSrc,
  /<Card heading="Authenticator App \(TOTP 2FA\)"/,
  'Account page must show the MFA label on the authenticator app card',
);

console.log('test-4650-account-mfa-label: PASS');
