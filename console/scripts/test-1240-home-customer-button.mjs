// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/HomePage.svelte'), 'utf8');
const api = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

assert.match(page, /Add Home customer/, 'HomePage has the Add Home customer button');
assert.match(page, /<Modal/, 'the button opens a dialog');
assert.match(page, /id="hc-name"/, 'dialog asks for the family name');
assert.match(page, /id="hc-email"/, 'dialog asks for the contact email');
assert.match(page, /ruruApi\.createHomeCustomer\(\{ name, contact_email: email \}\)/, 'dialog calls the create API with name and email only');
// The server refuses unknown fields, so the payload must not carry a plan.
const at = api.indexOf('createHomeCustomer');
assert.ok(at > 0, 'api has createHomeCustomer');
assert.ok(!/plan/.test(api.slice(at, at + 220)), 'create payload has no plan field');
console.log('Add Home customer checks passed.');