// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Topbar shell component must exist in the UI library and
// be imported by the console root. It fails if Topbar.svelte is deleted or the
// import is removed from App.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const topbar = path.join(root, 'src/lib/ui/Topbar.svelte');
const app = path.join(root, 'src/App.svelte');

assert.ok(fs.existsSync(topbar), 'console/src/lib/ui/Topbar.svelte must exist');

const appSrc = fs.readFileSync(app, 'utf8');
assert.match(
  appSrc,
  /from ['"]\.\/lib\/ui['"]/,
  'App.svelte must import from ./lib/ui',
);
assert.match(appSrc, /\bTopbar\b/, 'App.svelte must import Topbar from ./lib/ui');

console.log('PASS: console/src/lib/ui/Topbar.svelte exists and is imported by console/src/App.svelte');
