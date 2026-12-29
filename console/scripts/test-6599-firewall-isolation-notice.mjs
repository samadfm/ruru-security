// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: ProtectionFirewallPage shows a plain notice when the selected
// device is in isolation mode, telling the admin that the device keeps its
// isolation when a firewall policy is applied. Removing the notice or the
// isolation status check fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ProtectionFirewallPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// The device list must carry the server reported status so the page can detect
// isolation mode without a new API call.
assert.ok(
  content.includes('status: d.status'),
  `${file} must load the device status with each device`,
);

// The page must react to the selected device being isolated.
assert.ok(
  /selectedDeviceIsIsolated/.test(content),
  `${file} must compute whether the selected device is in isolation mode`,
);
assert.ok(
  /\{#if\s+selectedDeviceIsIsolated\}/.test(content),
  `${file} must show the notice only while the selected device is isolated`,
);

// The notice must say, in plain words, that isolation survives a policy apply.
assert.ok(
  content.includes('This device is in isolation mode'),
  `${file} must name the isolation mode in plain words`,
);
assert.ok(
  content.includes('It keeps its isolation when a firewall policy is applied.'),
  `${file} must say isolation is kept when a firewall policy is applied`,
);
assert.ok(
  content.includes(
    'Release isolation from the device details page to restore normal network access.',
  ),
  `${file} must tell the admin how isolation ends`,
);

console.log('test-6599-firewall-isolation-notice: PASS');
