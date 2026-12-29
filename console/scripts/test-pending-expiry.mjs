// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const src = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');
const at = src.indexOf('async function loadPendingCommands');
assert.ok(at > 0, 'loadPendingCommands exists');
const block = src.slice(at, at + 700);
// Expired commands must never show as pending approvals.
assert.match(block, /Date\.parse\(c\.expires_at\) > Date\.now\(\)/, 'pending list drops expired commands');
assert.match(block, /pending_signatures/, 'still lists commands waiting for signatures');
console.log('Pending approvals expiry checks passed.');