// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: VaultHealthPanel.svelte exists and keeps its password health panel.
// Fails if the component file is removed.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'components', 'VaultHealthPanel.svelte');

assert.ok(fs.existsSync(file), `${file} must exist`);

const content = fs.readFileSync(file, 'utf8');

assert.ok(content.includes('<script lang="ts">'), `${file} must be a TypeScript Svelte component`);
assert.ok(content.includes('interface Props'), `${file} must declare its Props interface`);
assert.ok(content.includes('readonly items: readonly VaultItem[]'), `${file} must declare the items prop`);
assert.ok(content.includes('Password health'), `${file} must show the password health heading`);
assert.ok(content.includes("from '../lib/vault/health'"), `${file} must import from the vault health module`);

console.log('test-6440-vault-health-panel-exists: PASS');
