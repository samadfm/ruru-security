// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const signInSrc = fs.readFileSync(path.join(root, 'src/components/SignInView.svelte'), 'utf8');

assert.match(
  signInSrc,
  /Forgot password/,
  'forgot password link text exists on the sign in page'
);

console.log('3860 Login page forgot password link text present.');
