// SPDX-License-Identifier: AGPL-3.0-only
// The setup-email onboarding step on DashboardPage must be marked done only
// when setupStatus.smtp_configured is true, so the SMTP not set up item
// disappears once SMTP settings are saved. Fails if that check is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DashboardPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const stepIdx = content.indexOf("id: 'setup-email'");
assert.ok(stepIdx !== -1, 'DashboardPage.svelte must declare the setup-email onboarding step');

const stepBlock = content.slice(stepIdx);
const doneIdx = stepBlock.indexOf('done:');
assert.ok(doneIdx !== -1, 'setup-email step must have a done condition');

const afterDone = stepBlock.slice(doneIdx);
assert.match(
  afterDone,
  /done:\s*setupStatus\?\.\s*smtp_configured\s*===\s*true/,
  "setup-email step done must be setupStatus.smtp_configured === true"
);

assert.match(
  content,
  /onboardingSteps\.some\(/,
  'DashboardPage must hide the checklist only when every step is done'
);

console.log('test-2970-smtp-banner-disappears: PASS.');
