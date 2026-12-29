// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const signInSrc = fs.readFileSync(path.join(root, 'src/components/SignInView.svelte'), 'utf8');
const setupSrc = fs.readFileSync(path.join(root, 'src/pages/SetupWizardPage.svelte'), 'utf8');
const teamSrc = fs.readFileSync(path.join(root, 'src/pages/TeamPage.svelte'), 'utf8');
const settingsSrc = fs.readFileSync(path.join(root, 'src/pages/SettingsPage.svelte'), 'utf8');
const alertsSrc = fs.readFileSync(path.join(root, 'src/pages/AlertsPage.svelte'), 'utf8');

// 1. Forgot password flow (both SMTP and non-SMTP paths + #reset completion).
assert.match(signInSrc, /Forgot password/);
assert.match(signInSrc, /Ask your Ruru owner to reset your password/);
assert.match(signInSrc, /Choose a new password/);

// 2. First-run setup wizard & Team invite/reset polish + HelpDrawer + field tooltips.
assert.match(setupSrc, /HelpDrawer/);
assert.match(setupSrc, /tip="/);
assert.match(teamSrc, /HelpDrawer/);
assert.match(teamSrc, /Reset password link/);
assert.match(teamSrc, /Set up email/);

// 3. SMTP presets, FormRow help text on every setting, Send test email, and Alerts not-set-up banner.
assert.match(settingsSrc, /Gmail with an app password/);
assert.match(settingsSrc, /help="/);
assert.match(settingsSrc, /HelpDrawer/);
assert.match(settingsSrc, /Send test email/);
assert.match(alertsSrc, /Set up email/);

console.log('UX-STANDARD accounts and SMTP UI checks passed.');
