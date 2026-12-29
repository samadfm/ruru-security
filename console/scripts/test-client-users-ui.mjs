// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for the client Users and sign in tab: client user list, add
// user dialog with console access and conditional password, role change,
// disable, and passkey step-up payloads bound by the server.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const clientDetail = read('src/pages/ClientDetailPage.svelte');
const clientUsers = read('src/components/client/ClientUsersSettings.svelte');
const api = read('src/lib/api.ts');
const pkg = JSON.parse(read('package.json'));

// --- Client settings wiring -------------------------------------------------

assert.match(clientDetail, /{ id: 'users', label: 'Users and sign in' }/);
assert.match(clientDetail, /import ClientUsersSettings/);
assert.match(clientDetail, /<ClientUsersSettings/);

// --- API client methods and routes -----------------------------------------

assert.match(api, /interface ApiTeamAdmin \{[\s\S]*?tenant_roles\?: Record<string, string>;[\s\S]*?\}/);
assert.match(api, /listClientUsers:\s*\(clientId: string\)/);
assert.match(api, /\/api\/v1\/clients\/\$\{encodeURIComponent\(clientId\)\}\/users/);
assert.match(api, /createClientUser:/);
assert.match(api, /updateClientUserRole:/);
assert.match(api, /\/users\/\$\{encodeURIComponent\(userId\)\}\/role/);
assert.match(api, /disableClientUser:/);
assert.match(api, /\/users\/\$\{encodeURIComponent\(userId\)\}\/disable/);

// --- Users list -------------------------------------------------------------

assert.match(clientUsers, /title="Users and sign in"/);
assert.match(clientUsers, /ruruApi\.listClientUsers\(clientId\)/);
assert.doesNotMatch(clientUsers, /ruruApi\.listTeam\(/);
assert.doesNotMatch(clientUsers, /ruruApi\.createInvite\(/);
assert.match(clientUsers, /label: 'Name'/);
assert.match(clientUsers, /label: 'Email'/);
assert.match(clientUsers, /label: 'Role'/);
assert.match(clientUsers, /label: 'Console access'/);
assert.match(clientUsers, /admin\.tenant_roles\?\.\[clientId\]/);
assert.match(clientUsers, /active \? 'On' : 'Off'/);

// --- Add user dialog --------------------------------------------------------

assert.match(clientUsers, /<Modal open=\{showAddUser\} title="Add user"/);
assert.match(clientUsers, /label="Email address"/);
assert.match(clientUsers, /label="Display name"/);
assert.match(clientUsers, /label="Role"/);
assert.match(clientUsers, /label: 'Client admin'/);
assert.match(clientUsers, /label: 'Viewer'/);
assert.match(clientUsers, /label="Console access"/);
assert.match(clientUsers, /bind:checked=\{newConsoleAccess\}/);
assert.match(clientUsers, /\{#if newConsoleAccess\}\s*<Input[\s\S]*?id="client-user-password"[\s\S]*?\/>\s*\{\/if\}/);

// --- Role change and disable ------------------------------------------------

assert.match(clientUsers, /ruruApi\.updateClientUserRole\(clientId, editingUser\.id, role, stepup\)/);
assert.match(clientUsers, /ruruApi\.disableClientUser\(clientId, user\.id, stepup\)/);

// --- Passkey step-up payloads match the server canonical targets -----------

assert.match(clientUsers, /performPasskeyStepUp\('team\.invite', \{[\s\S]*?email,[\s\S]*?role,[\s\S]*?tenant_ids:[\s\S]*?console_access: newConsoleAccess,[\s\S]*?\}\)/);
assert.match(clientUsers, /performPasskeyStepUp\('team\.role_change', \{[\s\S]*?target_admin_id: editingUser\.id\.trim\(\),[\s\S]*?role,[\s\S]*?tenant_ids:[\s\S]*?\}\)/);
assert.match(clientUsers, /performPasskeyStepUp\('team\.disable', \{[\s\S]*?target_admin_id: user\.id\.trim\(\),[\s\S]*?\}\)/);
assert.match(clientUsers, /if \(newConsoleAccess\) payload\.password = newPassword;/);

// --- Neutral wording and test registration ---------------------------------

assert.doesNotMatch(clientUsers, /microsoft|entra|google/i);
assert.match(pkg.scripts.test, /node scripts\/run-tests\.mjs/);
assert.match(read('scripts/test-list.mjs'), /'test-client-users-ui\.mjs'/);

console.log('test-client-users-ui: PASS');
