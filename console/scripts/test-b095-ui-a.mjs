// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for B-095 UI-A: Header logo, Dashboard, Clients page.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const ruruLogo = read('src/lib/RuruLogo.svelte');
const appSrc = read('src/App.svelte');
const dashboardPage = read('src/pages/DashboardPage.svelte');
const clientsPage = read('src/pages/ClientsPage.svelte');
const stylesCss = read('src/lib/styles.css');

// 1. Header logo: uses full colour owl mark from ruru-owl.svg (no CSS classes for logo parts)
assert.match(ruruLogo, /fill="#102030"/); // badge background
assert.match(ruruLogo, /stroke="#22c55e"/); // badge stroke, same vivid green as the tray protected owl
assert.match(ruruLogo, /fill="#1d6f7a"/); // owl body
assert.match(ruruLogo, /fill="#0d1824"/); // eye ring
assert.match(ruruLogo, /stroke="#e7eef5"/); // eye ring stroke
assert.match(ruruLogo, /fill="#f59e0b"/); // iris
assert.match(ruruLogo, /fill="#0b131e"/); // pupil
assert.match(ruruLogo, /fill="#ffffff"/); // glint
assert.match(ruruLogo, /fill="#fbbf24"/); // beak
assert.match(ruruLogo, /stroke="#9ad8e0"/); // chevron
assert.doesNotMatch(ruruLogo, /class="logo-badge"/);
assert.doesNotMatch(ruruLogo, /class="logo-owl"/);
assert.doesNotMatch(ruruLogo, /class="logo-eye-ring"/);
assert.doesNotMatch(ruruLogo, /class="logo-iris"/);
assert.doesNotMatch(ruruLogo, /class="logo-pupil"/);
assert.doesNotMatch(ruruLogo, /class="logo-glint"/);
assert.doesNotMatch(ruruLogo, /class="logo-beak"/);
assert.doesNotMatch(ruruLogo, /class="logo-chevron"/);

// CSS no longer has logo-* classes (they were removed)
assert.doesNotMatch(stylesCss, /\.logo-badge/);
assert.doesNotMatch(stylesCss, /\.logo-owl/);
assert.doesNotMatch(stylesCss, /\.logo-eye-ring/);
assert.doesNotMatch(stylesCss, /\.logo-iris/);
assert.doesNotMatch(stylesCss, /\.logo-pupil/);
assert.doesNotMatch(stylesCss, /\.logo-glint/);
assert.doesNotMatch(stylesCss, /\.logo-beak/);
assert.doesNotMatch(stylesCss, /\.logo-chevron/);

// 2. Simple/Detailed toggle removed from App.svelte
assert.doesNotMatch(appSrc, /Simple view/);
assert.doesNotMatch(appSrc, /Detailed view/);
assert.doesNotMatch(appSrc, /mode-toggle/);
assert.doesNotMatch(appSrc, /aria-pressed=\{mode ===/);
assert.doesNotMatch(appSrc, /mode = 'simple'/);
assert.doesNotMatch(appSrc, /mode = 'expert'/);

// 3. Dashboard: no Add devices button in main UI action-row (onboarding checklist may still reference it)
assert.doesNotMatch(dashboardPage, /action-row.*Add devices/);
assert.doesNotMatch(dashboardPage, /action-row.*onNavigate\('add-devices'\)/);
assert.match(dashboardPage, /<th>Severity<\/th>/);
assert.match(dashboardPage, /<th>Client<\/th>/);
assert.match(dashboardPage, /<th>Device<\/th>/);
assert.match(dashboardPage, /<th>Alert<\/th>/);
assert.match(dashboardPage, /<th>Time<\/th>/);
assert.match(dashboardPage, /getClientName\(alert\.tenant_id\)/);
assert.match(dashboardPage, /No open alerts right now/); // empty state
assert.doesNotMatch(dashboardPage, /mode === 'simple'/);
assert.doesNotMatch(dashboardPage, /Installation Security Score/);

// 4. Clients page: heading "Managed clients", form hidden by default, Add client button opens dialog
assert.match(clientsPage, /title="Managed clients"/);
assert.match(clientsPage, /Add client/);
assert.match(clientsPage, /addClientDialogOpen/);
assert.match(clientsPage, /openAddClientDialog/);
assert.match(clientsPage, /closeAddClientDialog/);
assert.match(clientsPage, /Modal open=\{addClientDialogOpen\}/);
assert.match(clientsPage, /onclose=\{closeAddClientDialog\}/);
assert.match(clientsPage, /Cancel/);
assert.doesNotMatch(clientsPage, /<Card heading="Add a Client">/); // form no longer visible by default

console.log('test-b095-ui-a: PASS');