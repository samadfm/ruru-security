// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Reports page file under console/src/pages is referenced
// by App.svelte, and App.svelte imports it, so the Reports page stays
// reachable from the console shell. Fails if the page file or the import is
// removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src', 'pages', 'ClientDetailPage.svelte');
const app = path.join(root, 'src', 'App.svelte');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/ClientDetailPage.svelte must exist so the Reports page is reachable',
);

const pageContent = fs.readFileSync(page, 'utf8');
assert.match(
  pageContent,
  /Monthly Compliance Reports/,
  'console/src/pages/ClientDetailPage.svelte must keep the Reports section',
);

const appSrc = fs.readFileSync(app, 'utf8');
assert.ok(
  appSrc.includes("import ClientDetailPage from './pages/ClientDetailPage.svelte';"),
  'App.svelte must import ClientDetailPage from ./pages/ClientDetailPage.svelte',
);

console.log('test-6472-reports-page-import: PASS');
