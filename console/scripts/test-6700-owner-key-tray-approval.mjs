// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const commandResultSrc = fs.readFileSync(path.join(root, 'src/lib/commandResult.ts'), 'utf8');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');
const devicePageSrc = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

// 1. commandResult.ts must point to the tray Approve button, not to reinstalling.
assert.match(commandResultSrc, /no pinned root/);
assert.match(commandResultSrc, /Press Approve owner key on this device page/);
assert.doesNotMatch(commandResultSrc, /reinstall/i, 'no pinned root message must point to the Approve owner key button, not reinstalling');

// 2. api.ts exposes owner_key_approval_pending and requestOwnerKeyApproval.
assert.match(apiSrc, /owner_key_approval_pending\?: boolean/);
assert.match(apiSrc, /requestOwnerKeyApproval:/);
assert.match(apiSrc, /\/owner-key-approval`/);

// 3. DeviceDetailPage uses passkey step-up device.owner_key_approve and shows the waiting line.
assert.match(devicePageSrc, /performPasskeyStepUp\('device\.owner_key_approve'/);
assert.match(devicePageSrc, /data-testid="owner-key-approval-pending"/);
assert.match(devicePageSrc, /Waiting for the computer to take the owner key/);

console.log('test-6700-owner-key-tray-approval: PASS');
