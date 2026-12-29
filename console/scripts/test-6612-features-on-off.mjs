// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: Client Features tab shows On and Off next to each toggle and a Saved message after saving.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const comp = fs.readFileSync(path.join(root, 'src/components/client/ClientFeaturesSettings.svelte'), 'utf8');

assert.match(comp, /feature-state/, 'Features tab missing On/Off state text next to toggles');
assert.match(comp, /f\.enabled \? 'On' : 'Off'/, 'Features tab must show On or Off per toggle');
assert.match(comp, /statusMsg = 'Saved\.'/, 'Features tab must show a Saved message after saving');

console.log('test-6612-features-on-off: PASS');
