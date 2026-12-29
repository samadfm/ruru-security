// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Styleguide page exists under console/src/pages,
// App.svelte imports and renders it, and the page imports existing UI
// components from ../lib/ui. Fails if the page file, the App.svelte
// reference, or an import is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src', 'pages', 'StyleguidePage.svelte');
const app = path.join(root, 'src', 'App.svelte');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/StyleguidePage.svelte must exist so the Styleguide page is reachable',
);

const appSrc = fs.readFileSync(app, 'utf8');
assert.ok(
  appSrc.includes("import StyleguidePage from './pages/StyleguidePage.svelte';"),
  'App.svelte must import StyleguidePage from ./pages/StyleguidePage.svelte',
);
assert.ok(
  appSrc.includes('<StyleguidePage'),
  'App.svelte must render StyleguidePage so the Styleguide page is reachable',
);

const pageSrc = fs.readFileSync(page, 'utf8');
assert.match(
  pageSrc,
  /from '\.\.\/lib\/ui'/,
  'Styleguide page must import UI components from ../lib/ui',
);

for (const component of ['Card', 'Button', 'Table']) {
  assert.ok(
    fs.existsSync(path.join(root, 'src/lib/ui', `${component}.svelte`)),
    `console/src/lib/ui/${component}.svelte must exist`,
  );
}

console.log('test-6496-styleguide-page: PASS');
