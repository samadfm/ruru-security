// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: HomeCustomerPortal.svelte keeps the vault tab with id vault
// in its tabs array. Fails if the vault tab is removed from the page. The
// component itself is not changed by this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const src = fs.readFileSync(
  path.join(root, 'src/components/HomeCustomerPortal.svelte'),
  'utf8',
);

assert.ok(
  src.includes("{ id: 'vault', label: 'Password vault' }"),
  'HomeCustomerPortal.svelte must keep the vault tab with id vault',
);

console.log('test-6450-home-portal-vault-tab: PASS');
