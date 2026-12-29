// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: Detections sub tab can be opened after Patches loaded, the layout fills the page,
// the sidebar brand says Ruru Security, and the software list tolerates a null catalogue.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const page = read('src/pages/ClientDetailPage.svelte');
const css = read('src/styles/glass.css');
const app = read('src/App.svelte');
const logo = read('src/lib/RuruLogo.svelte');
const inv = read('src/components/client/ClientSoftwareInventory.svelte');

assert.match(page, /active=\{threatsSubTab\}/, 'Threats tab must track its own sub tab');
assert.match(page, /\{:else if threatsSubTab === 'detections'\}/, 'Detections view must follow the sub tab');
assert.doesNotMatch(css, /\.glass-content \{[^}]*max-width: 1280px/, 'Content must use the full page width');
assert.match(app, /brandTitle="Ruru Security"/, 'Sidebar brand must say Ruru Security');
assert.match(logo, /stroke="#22c55e"/, 'Logo border must match the tray protected green');
assert.match(inv, /\(catalogueResponse\.entries \?\? \[\]\)/, 'Catalogue must tolerate null entries');

console.log('test-walkthrough-fixes-1228: PASS');