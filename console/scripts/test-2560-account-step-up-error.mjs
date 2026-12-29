// SPDX-License-Identifier: AGPL-3.0-only
// A failed passkey step up on My account (register remote action passkey,
// remove passkey) must show plain English instead of the raw server code.
// Fails if AccountPage.svelte stops using the shared mapping.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src', 'pages', 'AccountPage.svelte'), 'utf8');

assert.ok(page.includes("from '../lib/stepUpError'"), 'AccountPage must import the step up error helper');
const uses = page.split('stepUpErrorMessage(err)').length - 1;
assert.ok(uses >= 2, 'AccountPage must map step up errors for register remote action passkey and remove passkey');
console.log('test-2560-account-step-up-error: PASS');
