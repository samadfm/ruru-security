// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const appSrc = fs.readFileSync(path.join(root, 'src/App.svelte'), 'utf8');
const signInSrc = fs.readFileSync(path.join(root, 'src/components/SignInView.svelte'), 'utf8');

// 1. Shell renders immediately with skeletons and 3s unreachable banner (no blocking Connecting screen).
assert.doesNotMatch(appSrc, /Connecting to Ruru API/);
assert.match(appSrc, /apiUnreachableBanner/);
assert.match(appSrc, /3000\)/);
assert.match(appSrc, /<Skeleton/);
assert.doesNotMatch(appSrc, /Simple view/);
assert.doesNotMatch(appSrc, /Detailed view/);
assert.match(appSrc, /Last updated/);
assert.match(appSrc, /settingsNavItems/);

// 2. Two-step sign in using console/src/lib/ui components only.
assert.match(signInSrc, /from '\.\.\/lib\/ui'/);
assert.match(signInSrc, /step = \$state<1 \| 2>\(1\)/);
assert.match(signInSrc, /Continue/);
assert.match(signInSrc, /Sign in with a passkey/);
assert.doesNotMatch(signInSrc, /Leave blank if your account signs in with a passkey only/);
assert.match(signInSrc, /Use your passkey/);
assert.match(signInSrc, /Use a code from your authenticator app/);
assert.match(signInSrc, /Use a recovery code/);

console.log('B-054 shell and two-step sign-in UI checks passed.');
