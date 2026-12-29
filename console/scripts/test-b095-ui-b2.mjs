// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for B-095 UI-B2: Monthly report manual load, Client settings form layout.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const clientDetailPage = read('src/pages/ClientDetailPage.svelte');
const clientProfileSettings = read('src/components/client/ClientProfileSettings.svelte');
const clientEmailSettings = read('src/components/client/ClientEmailSettings.svelte');

// 1. Monthly report: does not auto-load on tab select
assert.doesNotMatch(clientDetailPage, /tab === 'reports'[^}]*void loadSnapshots/);
assert.doesNotMatch(clientDetailPage, /activeTab === 'reports'[^}]*void loadSnapshots/);

// 2. Monthly report: has snapshotsLoaded state
assert.match(clientDetailPage, /let snapshotsLoaded = \$state\(false\);/);

// 3. Monthly report: loadSnapshots sets snapshotsLoaded = true
assert.match(clientDetailPage, /snapshotsLoaded = true;/);

// 4. Monthly report: shows Load reports button when not loaded
assert.match(clientDetailPage, /\{#if !snapshotsLoaded\}/);
assert.match(clientDetailPage, /Load reports/);
assert.match(clientDetailPage, /onclick=\{loadSnapshots\}/);

// 5. Monthly report: shows table when loaded
assert.match(clientDetailPage, /{:else if monthlyReportSnapshots.length === 0}/);
assert.match(clientDetailPage, /{:else}/);
assert.match(clientDetailPage, /<table class="glass-table">/);

// 6. ClientProfileSettings: uses glass-form layout (labels above inputs via Input component)
assert.match(clientProfileSettings, /class="glass-form[\s"]/);
// Input component renders its own label and InfoTip via label and tip props
assert.match(clientProfileSettings, /label="Company name"/);
assert.match(clientProfileSettings, /label="Contact person"/);
assert.match(clientProfileSettings, /label="Contact email"/);

// 7. ClientProfileSettings: has tip prop on every field (InfoTip rendered by Input component)
assert.match(clientProfileSettings, /tip="Registered or trading name/);
assert.match(clientProfileSettings, /tip="Full name of the primary contact/);
assert.match(clientProfileSettings, /tip="Email address for the primary contact/);

// 8. ClientProfileSettings: required prop on required fields (rendered by Input component)
assert.match(clientProfileSettings, /required\s+bind:value=\{editName\}/);
assert.match(clientProfileSettings, /required\s+bind:value=\{editPrimaryName\}/);
assert.match(clientProfileSettings, /required\s+bind:value=\{editPrimaryEmail\}/);

// 9. ClientProfileSettings: grouped into Client details, Contacts, Service cards
assert.match(clientProfileSettings, /heading="Client details"/);
assert.match(clientProfileSettings, /heading="Contacts"/);
assert.match(clientProfileSettings, /heading="Service"/);

// 10. ClientProfileSettings: Contacts section has Primary, Technical, Billing subsections
assert.match(clientProfileSettings, /<h4>Primary contact<\/h4>/);
assert.match(clientProfileSettings, /<h4>Technical contact<\/h4>/);
assert.match(clientProfileSettings, /<h4>Billing contact<\/h4>/);

// 11. ClientEmailSettings: uses glass-form layout (labels above inputs via Input component)
assert.match(clientEmailSettings, /class="glass-form[\s"]/);
// Input component renders its own label and InfoTip via label and tip props
assert.match(clientEmailSettings, /label="Display name"/);
assert.match(clientEmailSettings, /label="Reply-To address"/);

// 12. ClientEmailSettings: has tip prop on every field (InfoTip rendered by Input component)
assert.match(clientEmailSettings, /tip="Name shown in the From line/);
assert.match(clientEmailSettings, /tip="Email address where replies/);

// 13. ClientEmailSettings: MSP mail server uses glass-read-only-stack (vertical layout)
assert.match(clientEmailSettings, /class="glass-read-only-stack"/);

// 14. No form-grid used for main form fields in ClientProfileSettings (replaced by form-stack)
const profileFormGridCount = (clientProfileSettings.match(/class="form-grid"/g) || []).length;
// Allow form-grid in MSP branding section only
assert.ok(profileFormGridCount <= 2, `ClientProfileSettings should not use form-grid for main forms, found ${profileFormGridCount} occurrences`);

// 15. No form-grid used for main form fields in ClientEmailSettings (replaced by form-stack)
const emailFormGridCount = (clientEmailSettings.match(/class="form-grid"/g) || []).length;
assert.ok(emailFormGridCount === 0, `ClientEmailSettings should not use form-grid for main forms, found ${emailFormGridCount} occurrences`);

console.log('test-b095-ui-b2: PASS');