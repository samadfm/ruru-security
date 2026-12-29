// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const signInSrc = fs.readFileSync(path.join(root, 'src/components/SignInView.svelte'), 'utf8');

// The sign in page must always show an email input and a password input.
assert.match(signInSrc, /id="signin-email"/, 'sign in page has an email input');
assert.match(signInSrc, /type="email"/, 'email input uses type email');
assert.match(signInSrc, /id="signin-password"/, 'sign in page has a password input');
assert.match(signInSrc, /type="password"/, 'password input uses type password');

console.log('test-4940-login-form: PASS');
