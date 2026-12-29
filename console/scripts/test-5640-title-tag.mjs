// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console/index.html must have a non empty title element so the
// browser tab shows the product name. Fails if the title element is removed or
// left empty.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');

const match = html.match(/<title>([\s\S]*?)<\/title>/);
assert.ok(match, 'console/index.html must contain a title element');
assert.ok(match[1].trim().length > 0, 'console/index.html title element must be non empty');

console.log('test-5640-title-tag: PASS');
