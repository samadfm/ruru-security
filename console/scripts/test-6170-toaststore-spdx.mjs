// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: toastStore.svelte.ts must keep the SPDX licence comment as its
// first line. Fails if the first line is changed or removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const storeSrc = fs.readFileSync(
  path.join(root, 'src/lib/ui/toastStore.svelte.ts'),
  'utf8',
);

const firstLine = storeSrc.split('\n')[0];
assert.strictEqual(
  firstLine,
  '// SPDX-License-Identifier: AGPL-3.0-only',
  'console/src/lib/ui/toastStore.svelte.ts must start with the SPDX licence comment',
);

console.log('test-6170-toaststore-spdx: PASS - toastStore.svelte.ts first line is the SPDX licence comment');
