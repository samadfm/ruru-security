// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const dev = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');
const app = fs.readFileSync(path.join(root, 'src/App.svelte'), 'utf8');
const api = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

// The device page warns up front when no Remote action passkey exists, with a way to My account.
assert.ok(api.includes('hasRemoteActionPasskey'), 'api has the passkey check');
assert.ok(dev.includes('missingRemotePasskey'), 'device page tracks the missing passkey');
assert.ok(dev.includes('data-testid="missing-remote-passkey"'), 'device page shows the banner');
assert.match(dev, /Open My account/, 'banner has an Open My account button');
assert.match(app, /onOpenAccount=\{\(\) => navigateTo\('account', 'account'\)\}/, 'app wires the button to My account');
console.log('Missing remote passkey banner checks passed.');