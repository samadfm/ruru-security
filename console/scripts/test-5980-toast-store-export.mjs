// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: toastStore.svelte.ts must keep exporting showToast so the UI
// can post notifications. Fails if the export is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const storeSrc = fs.readFileSync(
  path.join(root, 'src/lib/ui/toastStore.svelte.ts'),
  'utf8',
);

assert.match(storeSrc, /^export function showToast\(/m,
  'console/src/lib/ui/toastStore.svelte.ts must export showToast');

console.log('test-5980-toast-store-export: PASS - showToast is still exported from toastStore.svelte.ts');
