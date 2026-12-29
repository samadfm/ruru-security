// SPDX-License-Identifier: AGPL-3.0-only
// Contract test for ADR-048 Step 3: single_company console wording, navigation,
// route redirects, On/Off toggle labels, and forbidden MSP/Client wording scan.

import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';

const consoleDir = path.resolve(import.meta.dirname, '..');
const read = (rel) => fs.readFileSync(path.join(consoleDir, rel), 'utf8');

const apiTs = read('src/lib/api.ts');
const appSvelte = read('src/App.svelte');
const setupWizard = read('src/pages/SetupWizardPage.svelte');
const clientsPage = read('src/pages/ClientsPage.svelte');
const clientDetail = read('src/pages/ClientDetailPage.svelte');
const clientSites = read('src/components/client/ClientSitesSettings.svelte');
const clientProfile = read('src/components/client/ClientProfileSettings.svelte');
const dashboardPage = read('src/pages/DashboardPage.svelte');
const toggleSvelte = read('src/lib/ui/Toggle.svelte');

// 1. API contract: install_mode on SetupStatusResponse & AuthMeResponse, site.delete step-up.
assert.match(apiTs, /interface SetupStatusResponse[\s\S]*?install_mode\?:\s*'single_company'\s*\|\s*'provider'/, 'SetupStatusResponse must expose install_mode');
assert.match(apiTs, /interface AuthMeResponse[\s\S]*?install_mode\?:\s*'single_company'\s*\|\s*'provider'/, 'AuthMeResponse must expose install_mode');
assert.match(apiTs, /performPasskeyStepUp\('site\.delete'/, 'deleteClientSite must perform passkey step-up for site.delete');

// 2. App.svelte navigation & redirects in single_company mode.
assert.match(appSvelte, /const isSingleCompany = \$derived\(installMode === 'single_company'\)/, 'App.svelte must derive isSingleCompany');
assert.match(appSvelte, /!isSingleCompany \|\| \(item\.id !== 'home' && item\.id !== 'usage'\)/, 'Sidebar must hide home and usage in single_company mode');
assert.match(appSvelte, /isSingleCompany && item\.id === 'clients' \? 'Sites'/, 'Sidebar must label clients nav item as Sites in single_company mode');
assert.match(appSvelte, /if \(singleCompany && \/\^\\\/\(\?:h\\\/\|signup/, 'App.svelte must redirect provider-only paths to dashboard in single_company mode');
assert.match(appSvelte, /\{:else if !loading && !isSingleCompany && homePortalMode\}/, 'HomeCustomerPortal must be hidden in single_company mode');
assert.match(appSvelte, /\{:else if !loading && !isSingleCompany && homeSignupMode\}/, 'HomeSignUpPage must be hidden in single_company mode');
assert.match(appSvelte, /\{:else if !loading && !isSingleCompany && privacySettingsMode\}/, 'PrivacySettingsPage must be hidden in single_company mode');
assert.match(appSvelte, /\{:else if !loading && !isSingleCompany && profilesMode\}/, 'KidsProfilesPage must be hidden in single_company mode');
assert.match(appSvelte, /\{:else if activePage === 'home' && !isSingleCompany\}/, 'HomePage must be hidden in single_company mode');
assert.match(appSvelte, /\{:else if activePage === 'home-customer' && !isSingleCompany/, 'HomeCustomerPage must be hidden in single_company mode');
assert.match(appSvelte, /if \(!isSingleCompany && \(currentUser\.role === 'owner'/, 'App.svelte must not call installationDashboard in single_company mode');

// 3. Setup wizard hides Client prompts in single_company mode.
assert.match(setupWizard, /label=\{isSingleCompany \? 'Company name' : 'Installation name'\}/, 'SetupWizardPage must ask for Company name in single_company mode');
assert.match(setupWizard, /\{#if !isSingleCompany\}[\s\S]*?id="wiz-client"/, 'SetupWizardPage must hide First Client input in single_company mode');

// 4. ClientsPage renders Sites management in single_company mode.
assert.match(clientsPage, /\{#if isSingleCompany\}[\s\S]*?<PageHeader title="Sites"/, 'ClientsPage must render Sites page in single_company mode');
assert.match(clientsPage, /<ClientSitesSettings/, 'ClientsPage must mount ClientSitesSettings in single_company mode');

// 5. ClientDetailPage & ClientProfileSettings hide MSP/privacy/kids sections in single_company mode.
assert.match(clientDetail, /isSingleCompany \? 'Back to Sites' : 'Back to Clients'/, 'ClientDetailPage must show Back to Sites in single_company mode');
assert.match(clientDetail, /\.\.\.\(!isSingleCompany \? \[\{ id: 'privacy'/, 'ClientDetailPage must hide Privacy settings tab in single_company mode');
assert.match(clientDetail, /\.\.\.\(!isSingleCompany \? \[\{ id: 'web-filtering-profiles'/, 'ClientDetailPage must hide Web filtering profiles tab in single_company mode');
assert.match(clientProfile, /\{#if client\.is_self && !isSingleCompany\}[\s\S]*?<Card heading="MSP branding">/, 'ClientProfileSettings must hide MSP branding in single_company mode');
assert.match(clientProfile, /\{#if canManage && !isSingleCompany\}[\s\S]*?<Card heading="MSP notes">/, 'ClientProfileSettings must hide MSP notes in single_company mode');

// 6. Toggle component must show On and Off.
assert.match(toggleSvelte, /\{checked \? 'On' : 'Off'\}/, 'Toggle.svelte must display On and Off beside the switch');

// 7. Scan single_company user-facing strings to ensure neither "MSP" nor "Client" appears.
const forbiddenWordRe = /\b(?:MSP|Client|Clients)\b/i;

// Extract explicit single-company template / branch strings to scan.
const singleCompanySnippets = [
  { name: 'ClientsPage single_company block', text: clientsPage.slice(clientsPage.indexOf('{#if isSingleCompany}'), clientsPage.indexOf('{:else}\n<PageHeader title="Managed clients"')) },
  { name: 'ClientSitesSettings template', text: clientSites.slice(clientSites.indexOf('</script>')) },
  { name: 'DashboardPage single_company subheading', text: dashboardPage.match(/isSingleCompany \? `([^`]+)`/)?.[1] ?? '' },
  { name: 'DashboardPage single_company metric label', text: dashboardPage.match(/isSingleCompany \? '([^']+)' : 'Managed Clients'/)?.[1] ?? '' },
  { name: 'App.svelte single_company sites title', text: appSvelte.match(/case 'clients':\s*return isSingleCompany \? '([^']+)'/)?.[1] ?? '' },
  { name: 'App.svelte single_company site detail title', text: appSvelte.match(/case 'client-detail':[\s\S]*?\? \(selectedClient \? `([^`]+)` : '([^']+)'\)/)?.slice(1).join(' ') ?? '' },
  { name: 'ClientDetailPage single_company settings label', text: clientDetail.match(/label: isSingleCompany \? '([^']+)' : 'Client settings'/)?.[1] ?? '' },
  { name: 'ClientProfileSettings single_company branding heading', text: clientProfile.match(/heading=\{isSingleCompany \? '([^']+)' : 'Client branding'\}/)?.[1] ?? '' },
  { name: 'ClientProfileSettings single_company branding desc', text: clientProfile.match(/\{isSingleCompany \? '([^']+)' : 'Client logo shown/)?.[1] ?? '' },
];

for (const snippet of singleCompanySnippets) {
  assert.ok(snippet.text.length > 0, `Expected non-empty snippet for ${snippet.name}`);
  // Strip HTML/Svelte tag attributes and expression identifiers like clientId/onOpenClient so we scan visible user-facing text.
  const visibleText = snippet.text
    .replace(/<[^>]+>/g, ' ')
    .replace(/\{[^}]+\}/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  assert.equal(
    forbiddenWordRe.test(visibleText),
    false,
    `${snippet.name} contains forbidden MSP/Client wording in single_company mode: ${visibleText}`
  );
}

console.log('test-single-company-mode.mjs: PASS');
