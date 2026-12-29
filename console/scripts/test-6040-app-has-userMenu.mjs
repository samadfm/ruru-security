// SPDX-License-Identifier: AGPL-3.0-only
// App.svelte must keep the userMenuOpen state that drives the topbar user menu.
// Fails if the state declaration, the binding to the topbar, or the toggle is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const app = fs.readFileSync(path.join(root, 'src/App.svelte'), 'utf8');

assert.match(app, /userMenuOpen/, 'App.svelte must contain userMenuOpen');
assert.match(app, /let userMenuOpen = \$state\(false\)/, 'App.svelte must initialise userMenuOpen state');
assert.match(app, /userMenuOpen=\{userMenuOpen\}/, 'App.svelte must bind userMenuOpen to the topbar');
assert.match(app, /onUserMenuToggle/, 'App.svelte must toggle userMenuOpen');

console.log('test-6040-app-has-userMenu: PASS');
