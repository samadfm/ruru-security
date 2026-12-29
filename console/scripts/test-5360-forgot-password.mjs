// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the forgot password form on the sign in page must keep its email field.
// Fails if the email input is removed from SignInView.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'components', 'SignInView.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /id="forgot-email"/,
  `${file} must keep the email field on the forgot password form`,
);

console.log('test-5360-forgot-password: PASS');
