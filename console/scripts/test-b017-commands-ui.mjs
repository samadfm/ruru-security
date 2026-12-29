// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');
const modalSrc = fs.readFileSync(
  path.join(root, 'src/components/SignedCommandModal.svelte'),
  'utf8'
);
const healthSrc = fs.readFileSync(path.join(root, 'src/pages/HealthPage.svelte'), 'utf8');
const devSrc = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');
const addrSrc = fs.readFileSync(
  path.join(root, 'src/components/ServerAddressesSection.svelte'),
  'utf8'
);

assert.match(apiSrc, /createSignedCommand:/);
assert.match(apiSrc, /signCommandWithPasskey:/);
assert.match(apiSrc, /navigator\.credentials\.get/);
assert.match(apiSrc, /userVerification:\s*'required'/);

assert.match(modalSrc, /Approve signed fix:/);
assert.match(modalSrc, /Exact canonical payload being signed/);
assert.match(modalSrc, /Approve with passkey/);

assert.match(healthSrc, /SignedCommandModal/);
assert.match(healthSrc, /action="firewall\.enable"/);
assert.match(healthSrc, /Turn Windows Firewall on/);

assert.match(devSrc, /Signed fixes need a fresh install of the agent/);
assert.match(addrSrc, /root-signed origin update/);

console.log('B-017 signed commands UI checks passed.');
