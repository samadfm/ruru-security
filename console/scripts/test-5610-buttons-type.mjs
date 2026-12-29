// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the shared Button component must always render a type
// attribute on its button element so it can never accidentally submit a
// form. Removing the type prop, its default or the attribute fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'lib', 'ui', 'Button.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes("type?: 'button' | 'submit' | 'reset';"),
  `${file} must keep the type prop`
);

assert.ok(
  content.includes("type = 'button',"),
  `${file} must default type to button`
);

assert.ok(
  content.includes('{type}'),
  `${file} must render the type attribute on the button element`
);

console.log('test-5610-buttons-type: PASS');
