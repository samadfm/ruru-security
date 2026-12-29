// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: App.svelte must import Sidebar from ./lib/ui.
// It fails if the Sidebar import is removed or sourced from another module.
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { join } from 'path';

const APP = join('src', 'App.svelte');

function main() {
  const app = readFileSync(APP, 'utf-8');
  assert.ok(
    app.includes("import { Button, Card, Skeleton, Sidebar, Topbar, Toast } from './lib/ui';"),
    'App.svelte no longer imports Sidebar from ./lib/ui',
  );
  console.log('PASS: App.svelte imports Sidebar from ./lib/ui');
}

main();
