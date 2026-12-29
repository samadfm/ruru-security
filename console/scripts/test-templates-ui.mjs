// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

const protectionPages = [
  'ProtectionAntivirusPage',
  'ProtectionWebPage',
  'ProtectionFirewallPage',
  'ProtectionAsrPage',
  'ProtectionDeviceControlPage',
  'ProtectionExclusionsPage',
  'ProtectionApplicationControlPage',
  'ProtectionRansomwarePage',
  'ProtectionWebFilteringPage',
];

for (const name of protectionPages) {
  const src = fs.readFileSync(path.join(root, 'src/pages', `${name}.svelte`), 'utf8');
  // Built in templates are read only: no "Edit template" button on any protection page.
  assert.ok(!src.includes('Edit template'), `${name} must not have an Edit template button`);
}

const tmpl = fs.readFileSync(path.join(root, 'src/pages/ProtectionTemplatesPage.svelte'), 'utf8');

// Built in templates show a lock icon and are read only.
assert.match(tmpl, /aria-label="Built in template, read only"/);

// Custom templates can be edited, copied and deleted; built in ones cannot.
assert.match(tmpl, />Edit</);
assert.match(tmpl, />Copy as custom</);
assert.match(tmpl, />Delete</);

// A Create button lets admins add new custom templates.
assert.match(tmpl, />Create custom template</);

console.log('Policy templates UI checks passed.');
