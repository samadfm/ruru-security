// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Home customer portal page still exists under
// console/src/pages, App.svelte still imports and renders it, and the page
// still imports ruruApi and existing UI components. Fails if the page file,
// the App.svelte reference, or an import is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src/pages/HomeCustomerPage.svelte');
const app = path.join(root, 'src/App.svelte');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/HomeCustomerPage.svelte must exist so the Home portal page is reachable',
);

const appSrc = fs.readFileSync(app, 'utf8');
assert.ok(
  appSrc.includes("import HomeCustomerPage from './pages/HomeCustomerPage.svelte';"),
  'App.svelte must import HomeCustomerPage from ./pages/HomeCustomerPage.svelte',
);
assert.ok(
  appSrc.includes('<HomeCustomerPage'),
  'App.svelte must render HomeCustomerPage so the Home portal page is reachable',
);

const pageSrc = fs.readFileSync(page, 'utf8');
assert.match(
  pageSrc,
  /import \{ ruruApi, type ApiHomeCustomer, type ApiAlert, type ApiDevice \} from '\.\.\/lib\/api';/,
  'Home customer portal page must import ruruApi from ../lib/api',
);
assert.ok(
  fs.existsSync(path.join(root, 'src/lib/api.ts')),
  'console/src/lib/api.ts must exist',
);

assert.match(
  pageSrc,
  /import \{ Button, Card, PageHeader, Tabs, Input, Skeleton, InstallerGenerateModal \} from '\.\.\/lib\/ui';/,
  'Home customer portal page must import UI components from ../lib/ui',
);

for (const component of [
  'Button',
  'Card',
  'PageHeader',
  'Tabs',
  'Input',
  'Skeleton',
  'InstallerGenerateModal',
]) {
  assert.ok(
    fs.existsSync(path.join(root, 'src/lib/ui', `${component}.svelte`)),
    `console/src/lib/ui/${component}.svelte must exist`,
  );
}

console.log('test-6492-home-customer-page-imports: PASS');
