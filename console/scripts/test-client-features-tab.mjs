// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: Client Settings has a Features tab that reads and writes per Client switches.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/ClientDetailPage.svelte'), 'utf8');
const comp = fs.readFileSync(path.join(root, 'src/components/client/ClientFeaturesSettings.svelte'), 'utf8');
const api = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

assert.match(page, /id: 'features', label: 'Features'/, 'Client Settings missing Features tab');
assert.match(page, /<ClientFeaturesSettings/, 'Features tab does not render ClientFeaturesSettings');
assert.match(api, /getClientFeatures/, 'api missing getClientFeatures');
assert.match(api, /setClientFeature/, 'api missing setClientFeature');
for (const key of ['vault', 'remote_desktop', 'rmm', 'bitlocker_control']) {
  assert.ok(comp.includes(key), 'Features tab missing ' + key);
}
assert.match(comp, /not offered by the installation owner/i, 'Features tab must explain not offered features');

console.log('test-client-features-tab: PASS');