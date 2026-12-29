// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');
const devSrc = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

// api.ts exports a co-sign helper that does not apply the fresh envelope check
assert.match(apiSrc, /export async function coSignPendingCommand/);

// api.ts keeps the existing cancel route wrapper
assert.match(apiSrc, /cancelSignedCommand:/);

// ApiSignedCommand carries the challenge needed for co-signing an existing command
assert.match(apiSrc, /challenge_b64url\?:\s*string;/);

// DeviceDetailPage imports the co-sign helper and ApiSignedCommand
assert.match(devSrc, /coSignPendingCommand/);
assert.match(devSrc, /type ApiSignedCommand/);

// DeviceDetailPage loads pending commands on mount
assert.match(devSrc, /void loadPendingCommands\(\)/);

// Co sign only for commands still waiting for signatures, and cancel asks first
assert.match(devSrc, /await coSignPendingCommand\(/);
assert.match(devSrc, /cmd\.status !== 'pending_signatures'/);
assert.match(devSrc, /window\.confirm\('Cancel this command/);

// Cancel calls the existing cancel route
assert.match(devSrc, /ruruApi\.cancelSignedCommand\(/);

// The pending approvals card is present
assert.match(devSrc, /Pending command approvals/);

// Table columns cover action, targets, signed, expires, actions
assert.match(devSrc, /'action', label: 'Action'/);
assert.match(devSrc, /'targets', label: 'Target computers'/);
assert.match(devSrc, /'signed', label: 'Signed by'/);
assert.match(devSrc, /'expires', label: 'Expires'/);

// Co sign and Cancel buttons exist
assert.match(devSrc, /Co sign/);
assert.match(devSrc, /Cancel/);

// Delayed commands are read from the envelope, where issued_at and not_before live
assert.match(devSrc, /cmd\.envelope\.not_before/);
assert.match(devSrc, /Scheduled commands:/);

// The approver sees the computers, the creator, the earliest run time and every parameter before co signing.
assert.match(devSrc, /show details/);
assert.match(devSrc, /JSON\.stringify\(cmd\?\.envelope\.params/);
assert.match(devSrc, /cmd\?\.targets \?\? \[\]\)\.join/);

console.log('C6 pending approval card checks passed.');
