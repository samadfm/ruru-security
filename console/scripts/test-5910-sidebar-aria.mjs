// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the console sidebar landmark must expose an accessible name
// through an aria-label attribute so screen readers can announce it. Fails if
// the aria-label attribute is removed from Sidebar.svelte.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

function main() {
  const sidebar = read('src/lib/ui/Sidebar.svelte');

  assert.ok(
    sidebar.includes('aria-label'),
    'Sidebar.svelte no longer has an aria-label attribute on the sidebar landmark',
  );

  console.log('PASS: Sidebar.svelte has an aria-label attribute');
}

main();
