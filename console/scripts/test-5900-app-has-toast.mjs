// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: App.svelte imports and renders the Toast component so every
// page can show notifications. Removing the import or the Toast element fails
// this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'App.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes("import { Button, Card, Skeleton, Sidebar, Topbar, Toast } from './lib/ui';"),
  'App.svelte must import Toast from ./lib/ui',
);

assert.ok(content.includes('<Toast />'), 'App.svelte must render <Toast />');

console.log('test-5900-app-has-toast: PASS');
