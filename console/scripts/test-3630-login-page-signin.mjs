// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the sign in page must keep its Sign in button text.
// Fails if the Sign in button is removed from SignInView.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'components', 'SignInView.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /<Button\b[^>]*>\s*Sign in\s*<\/Button>/,
  `${file} must keep the Sign in button on the sign in page`,
);

console.log('test-3630-login-page-signin: PASS');
