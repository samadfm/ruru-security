// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console/src/App.svelte must start with the SPDX licence
// comment so every console entry point carries the same licence statement.
// Fails if the SPDX comment is removed from the first line of App.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const app = fs.readFileSync(path.join(root, 'src/App.svelte'), 'utf8');

const firstLine = app.split('\n')[0];
const spdx = '<!-- SPDX-License-Identifier: AGPL-3.0-only -->';

assert.strictEqual(
  firstLine,
  spdx,
  `console/src/App.svelte must start with the SPDX licence comment as its first line, but found: ${firstLine}`,
);

console.log('test-6100-app-spdx: PASS - App.svelte starts with the SPDX licence comment');
