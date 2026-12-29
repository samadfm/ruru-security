// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Sidebar must declare a version prop so the footer can
// show the console version. Fails if the prop is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'lib', 'ui', 'Sidebar.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('version?: string;'),
  `${file} must declare a version prop in the Props interface`,
);

assert.ok(
  content.includes('version ='),
  `${file} must destructure version with a default value`,
);

console.log('test-5970-sidebar-version-prop: PASS');
