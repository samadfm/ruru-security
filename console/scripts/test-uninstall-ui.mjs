// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for uninstall software from the device detail page and the
// client Software page with confirmation, step up, and live results.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const dialog = read('src/components/SoftwareUninstallDialog.svelte');
const softwareLib = read('src/lib/software.ts');
const devicePage = read('src/pages/DeviceDetailPage.svelte');
const clientPage = read('src/pages/ClientDetailPage.svelte');
const clientInventory = read('src/components/client/ClientSoftwareInventory.svelte');
const api = read('src/lib/api.ts');

// 1. Device detail page opens the confirmation dialog instead of sending at once.
assert.match(devicePage, /import SoftwareUninstallDialog from '\.\.\/components\/SoftwareUninstallDialog\.svelte';/);
assert.match(devicePage, /if uninstallTarget/);
assert.match(devicePage, /<SoftwareUninstallDialog/);
assert.match(devicePage, /triggerSoftwareUninstall/);
assert.doesNotMatch(devicePage, /ruruApi\.createSoftwareUninstallCommand/);

// 2. Client Software page lists installed programs and adds an Uninstall button per row.
assert.match(clientPage, /type ClientTab = [\s\S]*'software'/);
assert.match(clientPage, /id: 'software', label: 'Software'/);
assert.match(clientPage, /<ClientSoftwareInventory/);
assert.match(clientInventory, /import SoftwareUninstallDialog from '\.\.\/SoftwareUninstallDialog\.svelte';/);
assert.match(clientInventory, /device\.software/);
assert.match(clientInventory, /onclick=\{\(\) => openUninstall\(row\)\}/);
assert.match(clientInventory, /Uninstall/);
assert.doesNotMatch(clientInventory, /ruruApi\.createSoftwareUninstallCommand/);

// 3. The dialog names the program and the device before asking for confirmation.
assert.ok(dialog.includes('Remove <strong>{programName}</strong> version {programVersion} from <strong>{deviceName}</strong>?'));
assert.ok(dialog.includes('title="Uninstall software"'));

// 4. Confirm calls the specialized API which performs passkey step up for software.uninstall.
assert.ok(dialog.includes('createSoftwareUninstallCommand'));
assert.match(api, /performPasskeyStepUp\('software\.uninstall'/);
assert.ok(api.includes('/api/v1/clients/${encodeURIComponent(clientId)}/software/uninstall'));
assert.match(api, /target_ids: targetIds/);

// 5. The command string matches the only command the server will sign.
assert.ok(softwareLib.includes('winget uninstall --id ${packageId} --version ${version} --disable-interactivity'));

// 6. The dialog polls software-results and stops polling on terminal states.
assert.ok(dialog.includes('listSoftwareCommandResults'));
assert.ok(dialog.includes('window.setInterval'));
assert.ok(dialog.includes('2000'));
assert.ok(dialog.includes('stopPolling'));
assert.ok(dialog.includes('evaluateUninstallProgress'));

// 7. Every result state is shown, and failures include the message from the device.
assert.ok(softwareLib.includes("queued: 'Queued'"));
assert.ok(softwareLib.includes("running: 'Running'"));
assert.ok(softwareLib.includes("succeeded: 'Succeeded'"));
assert.ok(softwareLib.includes("failed: 'Failed'"));
assert.ok(softwareLib.includes('result.stderr'));
assert.ok(softwareLib.includes('result.stdout'));
assert.ok(dialog.includes('StatusPill'));

// 8. The result type mirrors the server response so missing completion and status are handled.
assert.match(api, /status\?: 'executed' \| 'refused' \| 'failed'/);

console.log('test-uninstall-ui: PASS');

// 8. A refused, failed, cancelled or expired command is shown with its reason,
// not left as Queued. The dialog reads the signed command record for that.
assert.ok(softwareLib.includes('export function commandOutcomeProgress'));
assert.ok(softwareLib.includes('The device refused this command'));
assert.ok(softwareLib.includes('The command expired before the device collected it'));
assert.ok(dialog.includes('commandOutcomeProgress'));
assert.ok(dialog.includes('listSignedCommands'));
