// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console/index.html must have a viewport meta tag so the
// console scales correctly on phones and tablets. Fails if the viewport meta
// tag is removed or its content is emptied.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');

assert.match(
  html,
  /<meta[^>]*\bname="viewport"[^>]*>/,
  'console/index.html must contain a viewport meta tag',
);

const content = html.match(
  /<meta[^>]*\bname="viewport"[^>]*\bcontent="([^"]*)"/,
);
assert.ok(content, 'console/index.html viewport meta tag must have a content attribute');
assert.ok(
  content[1].trim().length > 0,
  'console/index.html viewport meta tag content must be non empty',
);

console.log('test-5660-viewport-meta: PASS');
