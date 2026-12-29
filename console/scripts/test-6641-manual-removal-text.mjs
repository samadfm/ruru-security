// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: where a program shows "Needs manual removal" the message also
// tells the admin what to do next, in plain English, with no new buttons.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const read = (rel) => fs.readFileSync(path.join(root, rel), 'utf8');

const manualRemovalText =
  'Needs manual removal, this program has no safe silent uninstall yet. Ruru cannot remove this kind of program remotely yet and the admin should remove it on the computer.';

const softwareLib = read('src/lib/software.ts');
const dialog = read('src/components/SoftwareUninstallDialog.svelte');

// 1. software.ts reports the manual removal reason with the admin next step.
assert.ok(
  softwareLib.includes(manualRemovalText),
  'software.ts must include the manual removal sentence with the admin next step',
);

// 2. SoftwareUninstallDialog shows the same sentence where uninstall is unavailable,
// with no new buttons added.
assert.ok(
  dialog.includes(manualRemovalText),
  'SoftwareUninstallDialog.svelte must show the manual removal sentence with the admin next step',
);

console.log('test-6641-manual-removal-text: PASS');
