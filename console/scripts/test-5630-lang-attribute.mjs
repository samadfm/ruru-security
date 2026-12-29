// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console/index.html must set a lang attribute on the html
// element so browsers and screen readers know the page language. Fails if the
// lang attribute is removed from the html element.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');

assert.match(
  html,
  /<html[^>]*\blang="[^"]+"/,
  'console/index.html must set a lang attribute on the html element',
);

console.log('test-5630-lang-attribute: PASS');
