// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Account page still exists under console/src/pages and
// App.svelte still imports it, so the Account page stays reachable from the
// console shell. Fails if the page file or the App.svelte import is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src', 'pages', 'AccountPage.svelte');
const app = path.join(root, 'src', 'App.svelte');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/AccountPage.svelte must exist so the Account page is reachable',
);

const appSrc = fs.readFileSync(app, 'utf8');
assert.ok(
  appSrc.includes("import AccountPage from './pages/AccountPage.svelte';"),
  'App.svelte must import AccountPage from ./pages/AccountPage.svelte',
);

console.log('test-6474-account-page: PASS');
