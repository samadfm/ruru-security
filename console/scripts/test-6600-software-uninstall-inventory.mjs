// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: MSI and winget programs (not system_component) show an
// Uninstall button in ClientSoftwareInventory and DeviceDetailPage; EXE and
// unknown programs show the plain manual-removal reason; the vetted list gate
// sentence is gone.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const read = (rel) => fs.readFileSync(path.join(root, rel), 'utf8');

const softwareLib = read('src/lib/software.ts');
const clientInventory = read('src/components/client/ClientSoftwareInventory.svelte');
const devicePage = read('src/pages/DeviceDetailPage.svelte');
const dialog = read('src/components/SoftwareUninstallDialog.svelte');
const api = read('src/lib/api.ts');

// 1. ApiSoftwareSummary includes the inventory uninstall metadata fields.
for (const field of ['registry_key?: string;', 'msi_product_code?: string;', 'install_source?: string;', 'system_component?: boolean;']) {
  assert.ok(api.includes(field), `api.ts must include ${field} on ApiSoftwareSummary`);
}

// 2. software.ts removes the vetted list gate sentence and gates on install_source + system_component.
assert.ok(!softwareLib.includes('not on the vetted list'), 'software.ts must not mention the vetted list');
assert.ok(softwareLib.includes('app.system_component'), 'software.ts must check system_component');
assert.ok(softwareLib.includes("source === 'msi'"), 'software.ts must allow msi install_source');
assert.ok(softwareLib.includes("source === 'winget'"), 'software.ts must allow winget install_source');
assert.ok(
  softwareLib.includes('Needs manual removal, this program has no safe silent uninstall yet.'),
  'software.ts must show the manual removal reason for EXE and unknown programs',
);

// 3. ClientSoftwareInventory and DeviceDetailPage both compute and display row.reason.
for (const [name, content] of [
  ['ClientSoftwareInventory.svelte', clientInventory],
  ['DeviceDetailPage.svelte', devicePage],
]) {
  assert.ok(content.includes('uninstallUnavailableReason'), `${name} must use uninstallUnavailableReason`);
  assert.ok(content.includes('{row.reason}'), `${name} must render row.reason when uninstall is unavailable`);
  assert.ok(!content.includes('not on the vetted list'), `${name} must not mention the vetted list`);
}

// 4. SoftwareUninstallDialog submits identity-only payloads for msi and winget (no uninstall_string).
assert.ok(dialog.includes("source: 'msi'"), 'SoftwareUninstallDialog must support source=msi');
assert.ok(dialog.includes('msi_product_code: msiProductCode'), 'SoftwareUninstallDialog must send msi_product_code');
assert.ok(dialog.includes("source: 'winget'"), 'SoftwareUninstallDialog must support source=winget');
assert.ok(dialog.includes('display_name: programName'), 'SoftwareUninstallDialog must send display_name');

console.log('test-6600-software-uninstall-inventory: PASS');
