// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for T-118 UI-E: Software install/uninstall error banners.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const deviceDetailPage = read('src/pages/DeviceDetailPage.svelte');

// 1. Software install error state exists
assert.match(deviceDetailPage, /let softwareInstallErr = \$state\(''\);/);

// 2. Software uninstall error state exists
assert.match(deviceDetailPage, /let softwareUninstallErr = \$state\(''\);/);

// 3. triggerSoftwareInstall clears error on new attempt
assert.match(deviceDetailPage, /softwareInstallErr = '';/);

// 4. triggerSoftwareInstall sets error on failure
assert.match(deviceDetailPage, /softwareInstallErr = e instanceof Error \? e\.message : 'Software install failed'/);

// 5. triggerSoftwareUninstall clears error on new attempt
assert.match(deviceDetailPage, /softwareUninstallErr = '';/);

// 6. triggerSoftwareUninstall sets error on failure
assert.match(deviceDetailPage, /softwareUninstallErr = e instanceof Error \? e\.message : 'Software uninstall failed'/);

// 7. Inline error banner for software uninstall error in Installed software section
assert.match(deviceDetailPage, /activeTab === 'software'[\s\S]*?Installed software[\s\S]*?\{#if softwareUninstallErr\}[\s\S]*?role="alert"/);

// 8. Inline error banner for software install error in Available from catalogue section
assert.match(deviceDetailPage, /Available from catalogue[\s\S]*?\{#if softwareInstallErr\}[\s\S]*?role="alert"/);

// 9. Error banners use glass-notice-warning class
assert.match(deviceDetailPage, /\{#if softwareUninstallErr\}[\s\S]*?class="glass-notice glass-notice--warning"/);
assert.match(deviceDetailPage, /\{#if softwareInstallErr\}[\s\S]*?class="glass-notice glass-notice--warning"/);

console.log('test-t118-ui-e: PASS');