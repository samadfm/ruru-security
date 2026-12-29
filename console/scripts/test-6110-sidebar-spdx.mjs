// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: Sidebar.svelte must start with the SPDX licence comment.
// It fails if the comment is removed or moved off the first line.
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { join } from 'path';

const SIDEBAR = join('src', 'lib', 'ui', 'Sidebar.svelte');
const FIRST_LINE = '<!-- SPDX-License-Identifier: AGPL-3.0-only -->';

function main() {
  const sidebar = readFileSync(SIDEBAR, 'utf-8');
  const firstLine = sidebar.split('\n')[0];

  assert.strictEqual(
    firstLine,
    FIRST_LINE,
    'Sidebar.svelte first line must be the SPDX licence comment',
  );

  console.log('PASS: test-6110-sidebar-spdx: Sidebar.svelte starts with the SPDX licence comment');
}

main();
