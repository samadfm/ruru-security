// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the modal component keeps a close handler on its close
// button so the user can always dismiss the dialog. Removing the handler
// fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'lib', 'ui', 'Modal.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /<button[^>]*aria-label="Close dialog"[^>]*onclick=\{onclose\}[^>]*>/,
  'Modal.svelte must render a close button labelled Close dialog with an onclose handler',
);

assert.match(
  content,
  /onclick=\{onclose\}/,
  'Modal.svelte must keep the onclose close handler',
);

console.log('Modal.svelte keeps its close handler.');
