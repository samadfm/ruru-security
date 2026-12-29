// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const src = fs.readFileSync(path.join(root, 'src/lib/ui/Drawer.svelte'), 'utf8');

// The panel must be fixed to the right edge of the window, never inline under the browser bar.
assert.match(src, /\.ui-drawer\s*\{[^}]*position:\s*fixed/s, 'drawer is position fixed');
assert.match(src, /\.ui-drawer\s*\{[^}]*height:\s*100vh/s, 'drawer fills the window height');
assert.match(src, /\.ui-drawer\s*\{[^}]*z-index:/s, 'drawer sits above the page');
// The body scrolls by itself and has its own padding so text never touches the edge.
assert.match(src, /\.ui-drawer-content\s*\{[^}]*overflow-y:\s*auto/s, 'drawer body scrolls');
assert.match(src, /\.ui-drawer-content\s*\{[^}]*padding:/s, 'drawer body has padding');
// A visible Close button and a click outside both close it.
assert.ok(src.includes('ariaLabel="Close panel"'), 'drawer has a Close button');
assert.ok(src.includes('ui-drawer-backdrop'), 'drawer has a click away backdrop');

console.log('Drawer layout checks passed.');