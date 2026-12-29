// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Clients, Devices and Health sidebar links must still
// exist in the console navigation. Fails if any of them is removed from
// App.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'App.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes("simpleLabel: 'Health'"),
  `${file} must keep the Health sidebar link`,
);

assert.ok(
  content.includes("simpleLabel: 'Clients'"),
  `${file} must keep the Clients sidebar link`,
);

assert.ok(
  content.includes("simpleLabel: 'Devices'"),
  `${file} must keep the Devices sidebar link`,
);

console.log('test-3640-sidebar-links: PASS');
