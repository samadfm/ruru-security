// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/AccountPage.svelte'), 'utf8');

// The new passkey is created in the browser and its public key is read from the response.
assert.match(apiSrc, /export async function createRemoteActionPasskey/);
assert.match(apiSrc, /getPublicKey\(\)/);

// The public key is sent as unpadded base64url, which is what the server and agents decode.
assert.match(apiSrc, /replace\(\/=\+\$\/g, ''\)[\s\S]{0,80}public_key_spki: spkiB64Url/);

// Pinning the key needs a fresh step up bound to the exact key, before the register call.
const stepAt = pageSrc.indexOf("performPasskeyStepUp('commands.root_register'");
const postAt = pageSrc.indexOf('ruruApi.registerRootAuthenticator(');
assert.ok(stepAt > 0 && postAt > stepAt, 'step up must come before the register call');
assert.match(pageSrc, /key_id: created\.key_id/);
assert.match(pageSrc, /public_key_spki: created\.public_key_spki/);

// Only the Owner can use the button.
assert.match(pageSrc, /!security\.is_owner/);
assert.match(apiSrc, /registerRootAuthenticator:/);
assert.match(apiSrc, /\/api\/v1\/commands\/roots/);

// The remote action key must never replace the login passkey: its own user handle, not discoverable,
// and signing names the registered keys explicitly.
assert.match(apiSrc, /'ruru-remote-actions:' \+ email/);
assert.match(apiSrc, /residentKey: 'discouraged'/);
assert.match(apiSrc, /allowCredentials: allow/);
console.log('Remote action passkey registration checks passed.');