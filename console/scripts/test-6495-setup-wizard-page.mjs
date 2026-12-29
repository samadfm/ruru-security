// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Setup Wizard page still exists under console/src/pages,
// App.svelte still imports and renders it, and the page still imports ruruApi
// and existing UI components. Fails if the page file, the App.svelte import,
// or an import is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src/pages/SetupWizardPage.svelte');
const app = path.join(root, 'src/App.svelte');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/SetupWizardPage.svelte must exist so the Setup Wizard page is reachable',
);

const appSrc = fs.readFileSync(app, 'utf8');
assert.ok(
  appSrc.includes("import SetupWizardPage from './pages/SetupWizardPage.svelte';"),
  'App.svelte must import SetupWizardPage from ./pages/SetupWizardPage.svelte',
);
assert.ok(
  appSrc.includes('<SetupWizardPage'),
  'App.svelte must render the Setup Wizard page',
);

const pageSrc = fs.readFileSync(page, 'utf8');
assert.match(
  pageSrc,
  /import \{ createBrowserPasskey, ruruApi \} from '\.\.\/lib\/api';/,
  'Setup Wizard page must import ruruApi from ../lib/api',
);
assert.ok(
  fs.existsSync(path.join(root, 'src/lib/api.ts')),
  'console/src/lib/api.ts must exist',
);

assert.match(
  pageSrc,
  /import \{ Button, Card, Input, Select, Toggle, HelpDrawer \} from '\.\.\/lib\/ui';/,
  'Setup Wizard page must import UI components from ../lib/ui',
);

for (const component of ['Button', 'Card', 'Input', 'Select', 'Toggle', 'HelpDrawer']) {
  assert.ok(
    fs.existsSync(path.join(root, 'src/lib/ui', `${component}.svelte`)),
    `console/src/lib/ui/${component}.svelte must exist`,
  );
}

console.log('test-6495-setup-wizard-page: PASS');
