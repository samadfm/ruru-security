// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.dirname(fileURLToPath(import.meta.url));
const consoleRoot = path.resolve(dir, '..');

const apiSrc = fs.readFileSync(path.join(consoleRoot, 'src', 'lib', 'api.ts'), 'utf8');
const pageSrc = fs.readFileSync(path.join(consoleRoot, 'src', 'pages', 'AddDevicesPage.svelte'), 'utf8');

assert.match(apiSrc, /createInstallCode\s*:/, 'api.ts must define createInstallCode');
assert.match(apiSrc, /\/install-codes/, 'createInstallCode must POST to /install-codes');

assert.match(pageSrc, /ruruApi\.createInstallCode\(/, 'AddDevicesPage must call ruruApi.createInstallCode');
assert.match(pageSrc, /Download installer/, 'Windows flow must show Download installer button');
assert.match(
  pageSrc,
  /Copy this file to each computer and double click it; it works for/,
  'Windows flow must include plain-English multi-computer sentence'
);
assert.match(
  pageSrc,
  /Windows may show a SmartScreen warning until Ruru has a code signing certificate\./,
  'Windows flow must keep the unsigned SmartScreen note'
);
assert.match(pageSrc, /installCode\.linux_command/, 'Linux flow must display linux_command');
assert.match(pageSrc, /'Copy'/, 'Linux flow must include Copy button');
assert.doesNotMatch(
  pageSrc,
  /enrollment_bundle\.token|powershell_command/,
  'AddDevicesPage must never display raw install tokens or legacy PowerShell commands'
);

console.log('PASS: B-045 install UI checks');
