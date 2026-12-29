// SPDX-License-Identifier: AGPL-3.0-only
// The Account page keeps the change password section: card heading, the save
// form, the new password and confirm password inputs, and the submit button.
// Fails if any of these are removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/AccountPage.svelte'), 'utf8');

assert.match(pageSrc, /<Card heading="Password \(Argon2id \+ Server Pepper\)" /,
  'Account page must keep the change password card heading');
assert.match(pageSrc, /<form onsubmit={handleSavePassword} class="glass-form">/,
  'change password form must be present');
assert.match(pageSrc, /id="acct-new-pw"/, 'new password input must be present');
assert.match(pageSrc, /id="acct-confirm-pw"/, 'confirm password input must be present');
assert.match(pageSrc, /<Button type="submit" variant="primary" disabled={pwBusy}>/,
  'change password submit button must be present');

const cardPos = pageSrc.indexOf('<Card heading="Password (Argon2id + Server Pepper)"');
const formPos = pageSrc.indexOf('onsubmit={handleSavePassword}');
assert.ok(cardPos !== -1 && formPos !== -1 && cardPos < formPos,
  'change password card must come before its form');

console.log('account change password section checks passed.');
