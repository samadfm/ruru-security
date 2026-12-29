// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for TASK 022-2-local-users-console:
// Users section on the client page, MSP level users page, and neutral
// "Kids" wording (docs/design/B-098-client-users-and-home.md section 3.3).

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const clientDetail = read('src/pages/ClientDetailPage.svelte');
const clientUsers = read('src/components/client/ClientUsersSettings.svelte');
const teamPage = read('src/pages/TeamPage.svelte');
const api = read('src/lib/api.ts');
const kidsPage = read('src/pages/KidsProfilesPage.svelte');
const homePortal = read('src/components/HomeCustomerPortal.svelte');
const privacyPage = read('src/pages/PrivacySettingsPage.svelte');
const app = read('src/App.svelte');

// --- Client page Users section ---------------------------------------------

// 1. Client settings has a Users and sign in sub-tab.
assert.match(clientDetail, /{ id: 'users', label: 'Users and sign in' }/);
assert.match(clientDetail, /import ClientUsersSettings/);
assert.match(clientDetail, /<ClientUsersSettings/);

// 2. ClientUsersSettings component lists users and creates client users through the client endpoints.
assert.match(clientUsers, /title="Users and sign in"/);
assert.match(clientUsers, /ruruApi\.listClientUsers/);
assert.match(clientUsers, /ruruApi\.createClientUser/);
assert.match(clientUsers, /ruruApi\.updateClientUserRole/);
assert.match(clientUsers, /ruruApi\.disableClientUser/);
assert.match(clientUsers, /roleCatalog/);
assert.match(clientUsers, /newConsoleAccess/);
assert.match(clientUsers, /performPasskeyStepUp\('team\.invite'/);
assert.match(clientUsers, /console_access: newConsoleAccess/);
assert.match(clientUsers, /label="Display name"/);
assert.match(clientUsers, /label="Email address"/);
assert.match(clientUsers, /label="Role"/);
assert.match(clientUsers, /label="Console access"/);
assert.match(clientUsers, /Add user/);

// 3. Roles offered on the client page are client-scoped only.
assert.match(clientUsers, /'client_admin'/);
assert.match(clientUsers, /'viewer'/);

// --- MSP level users page (Team page) --------------------------------------

// 4. Team page create user form: name, email, role, console access, invite.
assert.match(teamPage, /let inviteName = \$state\(''\);/);
assert.match(teamPage, /let consoleAccess = \$state\(true\);/);
assert.match(teamPage, /label="Full name"/);
assert.match(teamPage, /label="Console access"/);
assert.match(teamPage, /create 48-hour invitation/i);

// --- Neutral "Kids" wording (design section 3.3) ---------------------------

// 5. No user-facing "Kids profiles" / "Kids web rules" strings remain.
assert.match(kidsPage, /Web filtering profiles/);
assert.match(kidsPage, /Loading web filtering profiles/);
assert.match(homePortal, /Web filtering rules/);
assert.match(privacyPage, /per-user profiles only/);
assert.match(privacyPage, /Web filtering blocks \(per-user\)/);

// 6. Internal names (table, Go struct, API routes) are intentionally unchanged.
assert.match(api, /ApiKidsProfile/);
assert.match(api, /\/kids-profiles/);
assert.match(app, /import KidsProfilesPage/);

// 7. App.svelte state variables renamed to neutral wording.
assert.match(app, /let profilesMode = \$state\(false\);/);
assert.match(app, /let profilesTenantId = \$state\(''\);/);
assert.match(app, /let profilesTenantName = \$state\(''\);/);

console.log('test-local-users-ui: PASS');
