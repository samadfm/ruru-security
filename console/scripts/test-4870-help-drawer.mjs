// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Help drawer must keep a Close button so a user can close
// it. Fails if the Close button or its onclose handler is removed from
// HelpDrawer.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'lib', 'ui', 'HelpDrawer.svelte');
const content = fs.readFileSync(file, 'utf8');

// The Help drawer must render a Close button that calls the onclose handler.
assert.match(
  content,
  /<Button[^>]*onclick=\{onclose\}[^>]*>Close help<\/Button>/,
  'HelpDrawer.svelte must still render the Close help button',
);

console.log('test-4870-help-drawer: PASS');
