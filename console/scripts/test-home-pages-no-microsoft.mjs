// SPDX-License-Identifier: AGPL-3.0-only
// Home edition pages must not mention Microsoft, Entra, Office 365, Google, Bing or Winget.
// The scan covers the Home pages and the shared console pages that can show Home
// content. The Home sign up and /home route wiring must stay enforced too.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { findHomeForbiddenWording, isHomeUiRoute } from '../uitest/run-tests.mjs';

const ROOT = join('src');
const HOME_PAGES = [
  'pages/HomePage.svelte',
  'pages/HomeSignUpPage.svelte',
  'pages/HomeCustomerPage.svelte',
  'components/HomeCustomerPortal.svelte',
  'pages/KidsProfilesPage.svelte',
  'pages/PrivacySettingsPage.svelte',
  'pages/AccountPage.svelte',
];

const PROTECTION_PAGES = [
  'pages/ProtectionAntivirusPage.svelte',
  'pages/ProtectionWebPage.svelte',
];

const FORBIDDEN = [/microsoft/i, /entra/i, /office 365/i, /google/i, /bing/i, /winget/i];
const HOME_BRANCH = /isHomeEdition \? '([^']*)' : '([^']*)'/g;

let failed = false;

function fail(message) {
  console.error(`FAIL: ${message}`);
  failed = true;
}

for (const file of HOME_PAGES) {
  const full = join(ROOT, file);
  const content = readFileSync(full, 'utf8');
  for (const re of FORBIDDEN) {
    const match = content.match(re);
    if (match) {
      fail(`${full} mentions "${match[0]}"`);
    }
  }
}

for (const file of PROTECTION_PAGES) {
  const content = readFileSync(join(ROOT, file), 'utf8');
  if (!content.includes("const isHomeEdition = $derived(client.edition === 'home')")) {
    fail(`${file} does not derive the Home edition from the selected client`);
  }
  let homeBranches = 0;
  const businessOnly = content.replace(HOME_BRANCH, (_line, homeText) => {
    homeBranches += 1;
    for (const re of FORBIDDEN) {
      const match = homeText.match(re);
      if (match) {
        fail(`${file} Home wording mentions "${match[0]}"`);
      }
    }
    return '';
  });
  if (homeBranches === 0) {
    fail(`${file} has no Home edition wording branch`);
  }
  for (const re of FORBIDDEN) {
    const match = businessOnly.match(re);
    if (match) {
      fail(`${file} mentions "${match[0]}" outside a Home edition check`);
    }
  }
}

const antivirus = readFileSync(join(ROOT, 'pages/ProtectionAntivirusPage.svelte'), 'utf8');
for (const phrase of ['built in antivirus', 'cloud lookup', 'web browser']) {
  if (!antivirus.includes(phrase)) {
    fail(`ProtectionAntivirusPage.svelte is missing the neutral wording "${phrase}"`);
  }
}
const web = readFileSync(join(ROOT, 'pages/ProtectionWebPage.svelte'), 'utf8');
if (!web.includes('web browser')) {
  fail('ProtectionWebPage.svelte is missing the neutral wording "web browser"');
}

const app = readFileSync(join(ROOT, 'App.svelte'), 'utf8');
const settingsStart = app.indexOf('settingsItems={settingsNavItems');
const settingsEnd = app.indexOf('.map(', settingsStart);
const settingsFilter = settingsStart >= 0 && settingsEnd > settingsStart ? app.slice(settingsStart, settingsEnd) : '';
if (!settingsFilter.includes('!isHomeEdition') || !settingsFilter.includes("item.id !== 'email'")) {
  fail('App.svelte does not hide the Email nav entry for the Home edition');
}
if (!/activePage === 'email'\s*&&\s*!isHomeEdition/.test(app)) {
  fail('App.svelte does not hide the Email route for the Home edition');
}

const homePortal = readFileSync(join(ROOT, 'components/HomeCustomerPortal.svelte'), 'utf8');
if (!homePortal.includes('Update and uninstall')) {
  fail('HomeCustomerPortal.svelte is missing the Update and uninstall section');
}
if (!homePortal.includes('Settings') || !homePortal.includes('Apps') || !homePortal.includes('Installed apps')) {
  fail('HomeCustomerPortal.svelte uninstall steps do not mention Settings, Apps, or Installed apps');
}
if (!homePortal.includes('Download agent installer')) {
  fail('HomeCustomerPortal.svelte is missing a link to the agent installer');
}

if (failed) {
  console.error('\nRemove the vendor wording from Home edition screens.');
  process.exit(1);
}

// 1. Verify uitest/run-tests.mjs catches Microsoft, Entra, Office 365, and Google on /home and /signup.
assert.equal(isHomeUiRoute('/home'), true);
assert.equal(isHomeUiRoute('/signup'), true);
assert.equal(isHomeUiRoute('/clients'), false);
assert.equal(findHomeForbiddenWording('/home', 'Sign in with Microsoft'), 'Microsoft');
assert.equal(findHomeForbiddenWording('/signup', 'Connect Entra ID'), 'Entra');
assert.equal(findHomeForbiddenWording('/home', 'Use Office 365'), 'Office 365');
assert.equal(findHomeForbiddenWording('/signup', 'Continue with Google'), 'Google');
assert.equal(findHomeForbiddenWording('/signup', 'Create your Ruru Security Home account'), null);
assert.equal(findHomeForbiddenWording('/clients', 'Microsoft Defender'), null);

// 2. Verify cmd/ruru-uitest/main.go includes both /home and /signup in getConsoleRoutes().
const uitestMain = readFileSync(join('..', 'cmd', 'ruru-uitest', 'main.go'), 'utf8');
assert.match(uitestMain, /Path:\s*"\/home".*RequiresAuth:\s*true/);
assert.match(uitestMain, /Path:\s*"\/signup".*RequiresAuth:\s*false/);

// 3. Verify App.svelte maps /home to activePage = 'home' and gates /signup on home_signup_enabled.
const appSrc = readFileSync(join(ROOT, 'App.svelte'), 'utf8');
assert.match(appSrc, /if\s*\(\/\^\\\/home\(\?:\\\/\|\$\)\/\.test\(path\)\)\s*\{[\s\S]*?activePage\s*=\s*'home'/);
assert.match(appSrc, /homeSignupAvailable\s*=\s*Boolean\(setupStatus\.home_signup_enabled\)/);
assert.match(appSrc, /Sign up unavailable/);
assert.ok(!appSrc.includes("activePage === 'home' && hasHomeCustomers"), 'App.svelte must render HomePage on /home even when no Home customers exist yet');

// 4. Verify HomeSignUpPage.svelte has no dead /home/signup/verify redirect and shows email-sent notice only after API success.
const signupSrc = readFileSync(join(ROOT, 'pages/HomeSignUpPage.svelte'), 'utf8');
assert.ok(!signupSrc.includes('/home/signup/verify'), 'HomeSignUpPage must not redirect to non-existent /home/signup/verify');
assert.ok(!signupSrc.includes("step === 'verify'"), 'HomeSignUpPage must not show verification email sent step before API call succeeds');
const completeCallIdx = signupSrc.indexOf('await ruruApi.createHomeCustomerWithPassword(payload)');
const setCompleteIdx = signupSrc.indexOf("step = 'complete'");
assert.ok(completeCallIdx > 0 && setCompleteIdx > completeCallIdx, 'HomeSignUpPage must enter complete step only after createHomeCustomerWithPassword succeeds');
const completeTemplateIdx = signupSrc.indexOf("{:else if step === 'complete'}");
const sentEmailIdx = signupSrc.indexOf('We have sent a verification email to');
assert.ok(completeTemplateIdx > 0 && sentEmailIdx > completeTemplateIdx, 'Verification email sent message must render only in complete step');

console.log('Home pages, /signup gate, /home route mapping, and uitest checks passed.');
console.log('Home edition screens contain no Microsoft, Entra, Office 365, Google, Bing or Winget mentions.');
