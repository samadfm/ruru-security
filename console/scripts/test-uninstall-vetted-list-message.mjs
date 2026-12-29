// SPDX-License-Identifier: AGPL-3.0-only
// The console has no screen for adding software catalogue entries, so no
// message may tell the user to add one there. Uninstall messages must explain
// when manual removal is needed instead of pointing at a missing catalogue screen.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const files = [
  'src/components/SoftwareUninstallDialog.svelte',
  'src/components/client/ClientSoftwareInventory.svelte',
  'src/pages/DeviceDetailPage.svelte',
];
for (const rel of files) {
  const text = fs.readFileSync(path.join(root, rel), 'utf8');
  assert.ok(!/Add it to the (software )?catalogue first/i.test(text), `${rel} must not send users to a catalogue screen that does not exist`);
  assert.ok(!text.includes('Open Settings, then Software catalogue'), `${rel} must not name a missing Settings screen`);
  assert.ok(!text.includes('Settings > Software catalogue'), `${rel} must not name a missing Settings screen`);
}
const dialog = fs.readFileSync(path.join(root, files[0]), 'utf8');
assert.ok(dialog.includes('Needs manual removal, this program has no safe silent uninstall yet.'), 'dialog must explain when manual removal is needed');
console.log('test-uninstall-vetted-list-message: PASS');
