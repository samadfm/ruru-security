// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the dashboard page still renders at least 3 card components.
// Fails if card components are removed from console/src/pages/DashboardPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/DashboardPage.svelte'), 'utf8');

const cardCount = (page.match(/<Card/g) ?? []).length;
assert.ok(cardCount >= 3, `Dashboard page renders ${cardCount} card components, expected at least 3`);

console.log('test-5270-dashboard-cards: PASS');
