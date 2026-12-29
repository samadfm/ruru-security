// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const src = fs.readFileSync(path.join(root, 'src/lib/ui/toastStore.svelte.ts'), 'utf8');

assert.match(src, /'info'/);
assert.match(src, /'good'/);
assert.match(src, /'warning'/);
assert.match(src, /'critical'/);

console.log('6090 toastStore defines tones info good warning critical.');
