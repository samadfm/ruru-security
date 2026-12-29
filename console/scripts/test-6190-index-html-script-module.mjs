// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console/index.html must load a script with type="module"
// so the console entry point is loaded as an ES module.
// Fails if the type="module" attribute is removed from index.html.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');

const expected = '<script type="module" src="/src/main.ts"></script>';

assert.ok(
  html.includes(expected),
  `console/index.html must load a script with type="module", but the ${expected} script tag was not found`,
);

console.log('test-6190-index-html-script-module: PASS - index.html loads a script with type="module"');
