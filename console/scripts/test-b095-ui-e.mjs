// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for B-095 UI-E: Software install/uninstall with passkey step-up.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const deviceDetailPage = read('src/pages/DeviceDetailPage.svelte');
const api = read('src/lib/api.ts');

// 1. Software tab shows installed software and available catalogue
assert.match(deviceDetailPage, /activeTab === 'software'/);
assert.match(deviceDetailPage, /Installed software/);
assert.match(deviceDetailPage, /Available from catalogue/);
assert.match(deviceDetailPage, /softwareCatalogue/);
assert.match(deviceDetailPage, /clientSoftwareCatalogue/);

// 2. Install button for each catalogue entry
assert.match(deviceDetailPage, /triggerSoftwareInstall/);
assert.match(deviceDetailPage, /onclick=\{\(\) => triggerSoftwareInstall\(entry\)\}/);

// 3. Uninstall button for each installed app
assert.match(deviceDetailPage, /triggerSoftwareUninstall/);
assert.match(deviceDetailPage, /onclick=\{\(\) => triggerSoftwareUninstall\(app\)\}/);

// 4. Uses specialized API for software install (with step-up)
assert.match(api, /createSoftwareInstallCommand/);
assert.match(api, /performPasskeyStepUp\('software\.install'/);
assert.match(api, /\/software\/install/);

// 5. Uses specialized API for software uninstall (with step-up)
assert.match(api, /createSoftwareUninstallCommand/);
assert.match(api, /performPasskeyStepUp\('software\.uninstall'/);
assert.match(api, /\/software\/uninstall/);

// 6. Step-up payload matches server canonical target (stepUpSoftwareInstallV1)
assert.match(api, /client_id: clientId\.trim\(\)/);
assert.match(api, /package_id: payload\.package_id\.trim\(\)/);
assert.match(api, /source: payload\.source/);
assert.match(api, /version: payload\.version\.trim\(\)/);
assert.match(api, /target_count: payload\.targets\.length/);

// 7. Step-up payload for uninstall matches server canonical target
assert.match(api, /client_id: clientId\.trim\(\)/);
assert.match(api, /package_id: payload\.package_id\.trim\(\)/);
assert.match(api, /version: payload\.version\.trim\(\)/);
assert.match(api, /target_count: payload\.targets\.length/);

// 8. Software results table shows recent operations
assert.match(deviceDetailPage, /Recent operations/);
assert.match(deviceDetailPage, /softwareResults/);
assert.match(deviceDetailPage, /listSoftwareCommandResults/);
assert.match(deviceDetailPage, /Package/);
assert.match(deviceDetailPage, /Operation/);
assert.match(deviceDetailPage, /Status/);
assert.match(deviceDetailPage, /Exit code/);
assert.match(deviceDetailPage, /Started/);

// 9. Loading and error states for catalogue
assert.match(deviceDetailPage, /loadingCatalogue/);
assert.match(deviceDetailPage, /catalogueErr/);
assert.match(deviceDetailPage, /Loading software catalogue/);
assert.match(deviceDetailPage, /Failed to load software catalogue/);

// 10. Disabled state when device is offline
assert.match(deviceDetailPage, /disabled=\{!device\.online\}/);

// 11. Catalogue filters by client allowed entries
assert.match(deviceDetailPage, /clientSoftwareCatalogue\.some\(c => c\.catalogue_id === entry\.id\)/);

console.log('test-b095-ui-e: PASS');
