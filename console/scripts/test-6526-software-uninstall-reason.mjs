// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the software tab shows a plain reason when uninstall is not
// available (device offline, system component, or non-MSI/winget installer).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const devicePage = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');
const softwareLib = fs.readFileSync(path.join(root, 'src/lib/software.ts'), 'utf8');

// 1. Device detail page uses the uninstallUnavailableReason helper.
assert.ok(
  devicePage.includes('uninstallUnavailableReason') && devicePage.includes("from '../lib/software'"),
  'DeviceDetailPage.svelte must import uninstallUnavailableReason',
);

// 2. Each software row carries a reason computed from the helper.
assert.ok(
  devicePage.includes('reason: uninstallUnavailableReason(app, device.online)'),
  'DeviceDetailPage.svelte must compute an uninstall-unavailable reason per row',
);

// 3. The action cell renders the reason text when uninstall is unavailable.
assert.ok(
  devicePage.includes('{row.reason}'),
  'DeviceDetailPage.svelte must render row.reason in the action cell',
);
assert.ok(
  devicePage.includes('class="glass-text-secondary"'),
  'DeviceDetailPage.svelte must style the unavailable reason as secondary text',
);

// 4. The helper explains why uninstall is unavailable in plain English and no longer mentions the vetted list.
assert.ok(
  softwareLib.includes('uninstallUnavailableReason'),
  'software.ts must export uninstallUnavailableReason',
);
assert.ok(
  softwareLib.includes('Device is offline, so uninstall is not available until it comes back online.'),
  'software.ts must give a plain offline reason',
);
assert.ok(
  softwareLib.includes('Needs manual removal, this program has no safe silent uninstall yet.'),
  'software.ts must give a plain manual removal reason for unsupported installers',
);
assert.ok(
  !softwareLib.includes('because it is not on the vetted list'),
  'software.ts must not mention the vetted list gate',
);

// 5. The helper returns an empty string when uninstall can be offered.
assert.ok(
  /return '';/.test(softwareLib.slice(softwareLib.indexOf('export function uninstallUnavailableReason'))),
  'software.ts must return an empty string when uninstall is available',
);

console.log('test-6526-software-uninstall-reason: PASS');
