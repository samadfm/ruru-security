// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Account page still shows the Change password button label.
// Fails if the Change password label is removed from AccountPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/AccountPage.svelte'), 'utf8');

assert.match(page, /Change password/, 'Change password label missing from account page');

console.log('test-5100-account-page: PASS');
