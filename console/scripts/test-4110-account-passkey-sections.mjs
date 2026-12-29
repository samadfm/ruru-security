// SPDX-License-Identifier: AGPL-3.0-only
// The Account page must expose a Passkeys card so admins can manage their
// sign in passkeys. Fails if the Passkeys heading is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/AccountPage.svelte'), 'utf8');

assert.match(
  pageSrc,
  /<Card heading="Passkeys/,
  'AccountPage must have a Passkeys card heading',
);

console.log('4110 account passkey sections checks passed.');
