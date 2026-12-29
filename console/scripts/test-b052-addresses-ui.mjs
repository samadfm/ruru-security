// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');
const sectionSrc = fs.readFileSync(
  path.join(root, 'src/components/ServerAddressesSection.svelte'),
  'utf8'
);
const settingsSrc = fs.readFileSync(path.join(root, 'src/pages/SettingsPage.svelte'), 'utf8');

assert.match(apiSrc, /getServerAddresses:\s*\(\)\s*=>\s*apiGet/);
assert.match(apiSrc, /performPasskeyStepUp\('settings\.server_addresses'/);
assert.match(apiSrc, /\/api\/v1\/settings\/server-addresses\/test/);

assert.match(sectionSrc, /Server addresses/);
assert.match(sectionSrc, /Public DNS name/);
assert.match(sectionSrc, /Public agent port/);
assert.match(sectionSrc, /confirmBareIP/);
assert.match(sectionSrc, /Test reachability/);
assert.match(sectionSrc, /Console stays on your local network or VPN/);

assert.match(settingsSrc, /import ServerAddressesSection from '\.\.\/components\/ServerAddressesSection\.svelte'/);
assert.match(settingsSrc, /<ServerAddressesSection\s+\{currentAdmin\}\s*\/>/);

console.log('B-052 Server addresses UI checks passed.');
