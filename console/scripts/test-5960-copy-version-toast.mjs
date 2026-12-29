// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the sidebar version button must say which version it copied.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = dirname(fileURLToPath(import.meta.url));
const sidebar = readFileSync(join(dir, '..', 'src', 'lib', 'ui', 'Sidebar.svelte'), 'utf8');

assert.doesNotMatch(sidebar, /showToast\('Version copied'/);
assert.match(sidebar, /Copied Ruru version/);
assert.match(sidebar, /navigator\.clipboard\.writeText\(version\)/);
console.log('test-5960-copy-version-toast: PASS');
