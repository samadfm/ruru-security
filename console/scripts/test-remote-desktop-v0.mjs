// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');
const protoSrc = fs.readFileSync(path.join(root, 'src/lib/remoteProtocol.ts'), 'utf8');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');
const clientDetailSrc = fs.readFileSync(path.join(root, 'src/pages/ClientDetailPage.svelte'), 'utf8');

// 1. SPDX line first in remoteProtocol.ts and binary codec exports exist.
assert.ok(protoSrc.startsWith('// SPDX-License-Identifier: AGPL-3.0-only'), 'remoteProtocol.ts must start with SPDX header');
assert.match(protoSrc, /export function decodeRemoteFrame/);
assert.match(protoSrc, /export function decodeRemoteStatus/);
assert.match(protoSrc, /export function encodeMouseMove/);
assert.match(protoSrc, /export function encodeMouseButton/);
assert.match(protoSrc, /export function encodeMouseWheel/);
assert.match(protoSrc, /export function encodeKeyEvent/);

// 2. api.ts uses /remote-sessions with device.remote_session step-up and has no legacy relay endpoints.
assert.match(apiSrc, /\/remote-sessions/);
assert.match(apiSrc, /performPasskeyStepUp\('device\.remote_session'/);
assert.match(apiSrc, /endRemoteSession:/);
assert.doesNotMatch(apiSrc, /getRemoteRelaySettings:/);
assert.doesNotMatch(apiSrc, /saveRemoteRelaySettings:/);
assert.doesNotMatch(apiSrc, /remote\.relay\.update/);

// 3. DeviceDetailPage has Remote desktop canvas viewer, WebSocket, input handlers, End session, offline and denied messages.
assert.match(pageSrc, /Remote desktop is switched off for your Company/);
assert.match(pageSrc, /This device is offline\. Bring it online before starting a remote desktop session\./);
assert.match(pageSrc, /Start session/);
assert.match(pageSrc, /End session/);
assert.match(pageSrc, /<canvas/);
assert.match(pageSrc, /remote-viewer-canvas/);
assert.match(pageSrc, /new WebSocket\(wsUrl\)/);
assert.match(pageSrc, /drawRemoteTiles/);
assert.match(pageSrc, /handleRemotePointerMove/);
assert.match(pageSrc, /handleRemoteKeyDown/);
assert.match(protoSrc, /export const STATUS_NO_USER_SESSION = 5/);
assert.match(protoSrc, /export const STATUS_TRAY_UNAVAILABLE = 6/);
assert.match(pageSrc, /The user at the device denied the remote desktop request\./);
assert.match(pageSrc, /No user is currently signed in on this computer\./);
assert.match(pageSrc, /The Ruru tray app is not running in the signed in user session/);
assert.doesNotMatch(pageSrc, /No remote desktop relay is configured/);
assert.doesNotMatch(pageSrc, /Remote ID to type in viewer/);
assert.doesNotMatch(pageSrc, /Self hosted relay/);

// 4. Client Settings no longer wires the legacy Remote desktop relay tab or component.
assert.equal(fs.existsSync(path.join(root, 'src/components/client/ClientRemoteRelaySettings.svelte')), false);
assert.doesNotMatch(clientDetailSrc, /ClientRemoteRelaySettings/);
assert.doesNotMatch(clientDetailSrc, /remote-relay/);

console.log('test-remote-desktop-v0: PASS');
