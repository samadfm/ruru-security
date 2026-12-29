// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the console route table still exposes routes for clients,
// devices, health, reports, alerts, audit and settings. Fails if any of
// these routes, or the reports tab, is removed from the console sources.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const app = fs.readFileSync(path.join(root, 'src/App.svelte'), 'utf8');
const clientDetail = fs.readFileSync(path.join(root, 'src/pages/ClientDetailPage.svelte'), 'utf8');

// Top-level routes registered in the console route table (App.svelte).
assert.ok(app.includes("import ClientsPage from './pages/ClientsPage.svelte';"), 'clients page is imported');
assert.ok(app.includes("activePage === 'clients'"), 'clients route is registered');
assert.ok(app.includes('<ClientsPage'), 'clients page is rendered');

assert.ok(app.includes("import DevicesPage from './pages/DevicesPage.svelte';"), 'devices page is imported');
assert.ok(app.includes("activePage === 'devices'"), 'devices route is registered');
assert.ok(app.includes('<DevicesPage'), 'devices page is rendered');

assert.ok(app.includes("import HealthPage from './pages/HealthPage.svelte';"), 'health page is imported');
assert.ok(app.includes("activePage === 'health'"), 'health route is registered');
assert.ok(app.includes('<HealthPage'), 'health page is rendered');

assert.ok(app.includes("import AlertsPage from './pages/AlertsPage.svelte';"), 'alerts page is imported');
assert.ok(app.includes("activePage === 'alerts'"), 'alerts route is registered');
assert.ok(app.includes('<AlertsPage'), 'alerts page is rendered');

// The activity page is the console audit log route.
assert.ok(app.includes("import ActivityPage from './pages/ActivityPage.svelte';"), 'activity page is imported');
assert.ok(app.includes("activePage === 'activity'"), 'activity route is registered');
assert.ok(app.includes('<ActivityPage'), 'activity page is rendered');

assert.ok(app.includes("import SettingsPage from './pages/SettingsPage.svelte';"), 'settings page is imported');
assert.ok(app.includes('<SettingsPage'), 'settings page is rendered');

// The reports tab inside the client detail page keeps the reports route.
assert.ok(clientDetail.includes("tab === 'reports'"), 'reports tab is registered');
assert.ok(clientDetail.includes("activeTab === 'reports'"), 'reports tab is rendered');

console.log('test-4850-router-routes: PASS');
