// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

// 1. api.ts exposes fixed_drives, remote sessions, and bitlocker.disable step-up helpers.
assert.match(apiSrc, /fixed_drives\?: string\[\]/);
assert.match(apiSrc, /listRemoteSessions:/);
assert.match(apiSrc, /createRemoteSession:/);
assert.match(apiSrc, /performPasskeyStepUp\('device\.remote_session'/);
assert.match(apiSrc, /createBitlockerDisableCommand:/);
assert.match(apiSrc, /performPasskeyStepUp\('bitlocker\.disable'/);

// 2. DeviceDetailPage has Remote desktop tab, RMM heading grouping, all fixed drives in Files, and Turn on / Turn off per BitLocker drive.
assert.match(pageSrc, /id: 'remote-desktop', label: 'Remote desktop'/);
assert.match(pageSrc, /Start remote session/);
assert.match(pageSrc, /A Client owner can turn it on in Client features/);
assert.match(pageSrc, /<span class="meta-line">RMM<\/span>/);
assert.match(pageSrc, /fixedDrives/);
assert.match(pageSrc, /Turn on/);
assert.match(pageSrc, /Turn off/);

console.log('test-6720-rmm-remote-desktop-drives-bitlocker: PASS');
