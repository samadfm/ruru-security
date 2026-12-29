// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the policies page exists and App.svelte references it.
// Fails if console/src/pages/PoliciesPage.svelte is removed or App.svelte stops importing it.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pageFile = path.join(root, 'src/pages/PoliciesPage.svelte');
const appFile = path.join(root, 'src/App.svelte');

assert.ok(fs.existsSync(pageFile), 'Policies page file console/src/pages/PoliciesPage.svelte must exist');

const app = fs.readFileSync(appFile, 'utf8');
assert.ok(app.includes("import PoliciesPage from './pages/PoliciesPage.svelte';"), 'App.svelte must import the policies page');
assert.ok(app.includes('<PoliciesPage'), 'App.svelte must render the policies page');

console.log('test-6485-policies-page-contract: PASS');
