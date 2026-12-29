// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Usage page still exists under console/src/pages,
// App.svelte still imports it, and the page still imports ruruApi and
// existing UI components. Fails if the page file, the App.svelte import,
// or an import is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src/pages/UsagePage.svelte');
const app = path.join(root, 'src/App.svelte');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/UsagePage.svelte must exist so the Usage page is reachable',
);

const appSrc = fs.readFileSync(app, 'utf8');
assert.ok(
  appSrc.includes("import UsagePage from './pages/UsagePage.svelte';"),
  'App.svelte must import UsagePage from ./pages/UsagePage.svelte',
);

const pageSrc = fs.readFileSync(page, 'utf8');
assert.match(
  pageSrc,
  /import \{ ruruApi, type ApiUsageExport, type ApiUsageExportsResponse, type ApiClient \} from '\.\.\/lib\/api';/,
  'Usage page must import ruruApi from ../lib/api',
);
assert.ok(
  fs.existsSync(path.join(root, 'src/lib/api.ts')),
  'console/src/lib/api.ts must exist',
);

assert.match(
  pageSrc,
  /import \{ Badge, Button, Card, InfoTip, PageHeader, Select, Table \} from '\.\.\/lib\/ui';/,
  'Usage page must import UI components from ../lib/ui',
);

for (const component of [
  'Badge',
  'Button',
  'Card',
  'InfoTip',
  'PageHeader',
  'Select',
  'Table',
]) {
  assert.ok(
    fs.existsSync(path.join(root, 'src/lib/ui', `${component}.svelte`)),
    `console/src/lib/ui/${component}.svelte must exist`,
  );
}

console.log('test-6493-usage-page: PASS');
