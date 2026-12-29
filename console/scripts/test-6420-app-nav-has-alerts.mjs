// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: App.svelte must keep a main navigation item with key "alerts"
// (the Alerts page). It fails if that nav item is removed from mainNavItems.
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { join } from 'path';

const APP = join('src', 'App.svelte');

function main() {
  const app = readFileSync(APP, 'utf-8');

  assert.ok(
    app.includes("key: 'alerts'"),
    'App.svelte mainNavItems no longer has a nav item with key "alerts"',
  );

  assert.match(
    app,
    /key:\s*'alerts'\s*,[\s\S]*?id:\s*'alerts'/,
    'App.svelte nav item with key "alerts" must keep id "alerts"',
  );

  console.log('PASS: App.svelte has a main nav item with key "alerts"');
}

main();
