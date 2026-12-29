// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');
const clientDetailSrc = fs.readFileSync(path.join(root, 'src/pages/ClientDetailPage.svelte'), 'utf8');
const relaySettingsSrc = fs.readFileSync(path.join(root, 'src/components/client/ClientRemoteRelaySettings.svelte'), 'utf8');
const relayDocSrc = fs.readFileSync(path.join(root, '../docs/REMOTE_RELAY.md'), 'utf8');

// 1. api.ts exposes relay settings with remote.relay.update step-up, device.remote_session step-up, and session end.
assert.match(apiSrc, /getRemoteRelaySettings:/);
assert.match(apiSrc, /saveRemoteRelaySettings:/);
assert.match(apiSrc, /performPasskeyStepUp\('remote\.relay\.update'/);
assert.match(apiSrc, /performPasskeyStepUp\('device\.remote_session'/);
assert.match(apiSrc, /endRemoteSession:/);
assert.doesNotMatch(apiSrc, /one_time_password:\s*payload\.one_time_password/);

// 2. DeviceDetailPage checks remoteDesktopEnabled and remoteRelayConfigured with honest text.
assert.match(pageSrc, /Remote desktop is switched off for your Company/);
assert.match(pageSrc, /No remote desktop relay is configured for your Company/);
assert.match(pageSrc, /Start remote session/);
assert.match(pageSrc, /Remote ID to type in viewer/);
assert.match(pageSrc, /End session/);

// 3. Client Settings wires Remote desktop relay screen (Owner/MSP admin only) and docs/REMOTE_RELAY.md exists.
assert.match(clientDetailSrc, /ClientRemoteRelaySettings/);
assert.match(clientDetailSrc, /id: 'remote-relay', label: 'Remote desktop relay'/);
assert.match(relaySettingsSrc, /currentAdmin\?\.role === 'owner' \|\| currentAdmin\?\.role === 'msp_admin'/);
assert.match(relaySettingsSrc, /Save relay settings/);
assert.match(relayDocSrc, /id_ed25519\.pub/);
assert.match(relayDocSrc, /hbbs/);
assert.match(relayDocSrc, /hbbr/);

console.log('test-remote-desktop-v0: PASS');
