// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the modal component must render inside a native dialog
// element so screen readers announce it as a dialog. Removing the dialog
// element fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'lib', 'ui', 'Modal.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /<dialog[^>]*class="glass-modal \{className\}"[^>]*aria-modal="true"[^>]*>/,
  'Modal.svelte must render the modal inside a dialog element',
);

console.log('Modal.svelte uses a dialog element.');
