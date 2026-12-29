// SPDX-License-Identifier: AGPL-3.0-only
// The Help drawer Close button must remain in HelpDrawer.svelte so a user can
// close the drawer. Fails if the Close button or its wrapper is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'lib', 'ui', 'HelpDrawer.svelte');
const content = fs.readFileSync(file, 'utf8');

// The Close button must still be rendered inside the drawer.
assert.match(
  content,
  /<Button[^>]*>Close help<\/Button>/,
  'HelpDrawer.svelte must still render the Close help button',
);

// The close action area must still wrap the Close button.
assert.match(
  content,
  /<div class="help-close">/,
  'HelpDrawer.svelte must still wrap the Close button in help-close',
);

console.log('test-3690-help-drawer-close: PASS');
