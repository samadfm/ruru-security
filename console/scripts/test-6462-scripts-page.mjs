// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Scripts page file still exists under console/src/pages
// and App.svelte still imports and renders it, so the Scripts page stays
// reachable from the console shell. Fails if the page file, the import, or
// the render reference is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src', 'pages', 'ScriptLibraryPage.svelte');
const app = path.join(root, 'src', 'App.svelte');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/ScriptLibraryPage.svelte must exist so the Scripts page is reachable',
);

const appSrc = fs.readFileSync(app, 'utf8');
assert.ok(
  appSrc.includes("import ScriptLibraryPage from './pages/ScriptLibraryPage.svelte';"),
  'App.svelte must import ScriptLibraryPage from ./pages/ScriptLibraryPage.svelte',
);
assert.ok(
  appSrc.includes('<ScriptLibraryPage'),
  'App.svelte must render ScriptLibraryPage so the Scripts page is reachable',
);

console.log('test-6462-scripts-page: PASS');
