// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: Topbar.svelte exists and App.svelte imports and renders it so
// every page has the top navigation bar. Fails if either is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const topbar = path.join(root, 'src', 'lib', 'ui', 'Topbar.svelte');
const app = path.join(root, 'src', 'App.svelte');
const content = fs.readFileSync(app, 'utf8');

assert.ok(fs.existsSync(topbar), `${topbar} must exist`);

assert.ok(
  content.includes("import { Button, Card, Skeleton, Sidebar, Topbar, Toast } from './lib/ui';"),
  `${app} must import Topbar from ./lib/ui`,
);

assert.ok(content.includes('<Topbar'), `${app} must render the Topbar component`);

console.log('test-5920-topbar-exists: PASS');
