// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the sidebar must render a nav element with class
// glass-sidebar__nav. It fails if that element or class is removed from
// src/lib/ui/Sidebar.svelte.
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { join } from 'path';

const SIDEBAR = join('src', 'lib', 'ui', 'Sidebar.svelte');

function main() {
  const sidebar = readFileSync(SIDEBAR, 'utf-8');
  assert.ok(
    sidebar.includes('<nav class="glass-sidebar__nav">'),
    'Sidebar.svelte no longer has a nav element with class glass-sidebar__nav',
  );
  console.log('PASS: src/lib/ui/Sidebar.svelte has a nav element with class glass-sidebar__nav');
}

main();
