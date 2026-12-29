// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the sign in page keeps its Sign in button label so users
// can submit their credentials. Fails if the label is removed from
// console/src/components/SignInView.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const signInSrc = fs.readFileSync(path.join(root, 'src/components/SignInView.svelte'), 'utf8');

assert.match(
  signInSrc,
  /<Button type="submit" variant="primary" loading=\{loginBusy\}>\s*Sign in\s*<\/Button>/,
  'Sign in button label missing from sign in page',
);

console.log('test-4570-login-button: PASS');
