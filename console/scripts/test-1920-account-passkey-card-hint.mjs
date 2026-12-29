// SPDX-License-Identifier: AGPL-3.0-only
// The Remote action passkeys card on the Account page shows the enrol hint
// above the Register remote action passkey root button. Fails if the hint
// sentence is removed or moved below the button.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/AccountPage.svelte'), 'utf8');

const hint = 'After registering, enrol your computers again so they trust this passkey.';
assert.match(
  pageSrc,
  /After registering, enrol your computers again so they trust this passkey\./,
  'Remote action passkey card must show the enrol hint',
);

const hintPos = pageSrc.indexOf(hint);
const buttonPos = pageSrc.indexOf('handleRegisterRemoteActionPasskey}');
assert.ok(hintPos !== -1, 'enrol hint must be present');
assert.ok(buttonPos !== -1, 'Register remote action passkey button must be present');
assert.ok(hintPos < buttonPos, 'enrol hint must appear above the Register button');

console.log('account passkey card hint checks passed.');
