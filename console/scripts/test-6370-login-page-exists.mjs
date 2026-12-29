// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the console sign in component must exist under console/src.
// Fails if console/src/components/SignInView.svelte is removed or its sign in
// heading is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const signIn = path.join(root, 'src/components/SignInView.svelte');

assert.ok(fs.existsSync(signIn), 'console/src/components/SignInView.svelte must exist');

const src = fs.readFileSync(signIn, 'utf8');

assert.match(src, /Sign in to Ruru/, 'SignInView.svelte must keep the sign in heading');
assert.match(src, /signin-shell/, 'SignInView.svelte must keep the sign in shell');

console.log('test-6370-login-page-exists: PASS - sign in component exists under console/src');
