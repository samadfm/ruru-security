// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Activity nav item must still exist in the console
// App.svelte main navigation. Fails if the nav item with id activity is
// removed from App.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const app = fs.readFileSync(path.join(root, 'src', 'App.svelte'), 'utf8');

assert.match(app, /id: 'activity',/, 'Activity nav item id missing from App.svelte');
assert.match(app, /simpleLabel: 'Activity',/, 'Activity nav item label missing from App.svelte');

console.log('test-6400-app-nav-has-activity: PASS');
