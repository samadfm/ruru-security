// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the sign in page keeps its email field label so users
// can identify the email input. Fails if the label is removed from
// console/src/components/SignInView.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const signInSrc = fs.readFileSync(path.join(root, 'src/components/SignInView.svelte'), 'utf8');

assert.match(
  signInSrc,
  /label="Email address"/,
  'email field label missing from sign in page',
);

console.log('test-4220-login-email-field: PASS');
