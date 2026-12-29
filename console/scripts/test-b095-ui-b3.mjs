// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for B-095 UI-B3: Device Detections tab text overflow fix.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const deviceDetailPage = read('src/pages/DeviceDetailPage.svelte');

// 1. Detections tab uses expandedDetections state to track expanded rows
assert.match(deviceDetailPage, /let expandedDetections = \$state<Set<number>>\(new Set\(\)\);/);

// 2. Path cell uses detection-path-cell class for styling
assert.match(deviceDetailPage, /class="detection-path-cell"/);

// 3. Path renders detection-path wrapper with code and toggle button
assert.match(deviceDetailPage, /class="detection-path"/);
assert.match(deviceDetailPage, /class="detection-path-toggle"/);

// 4. Code element has expanded class binding
assert.match(deviceDetailPage, /class:expanded=\{row\.pathExpanded\}/);

// 5. Toggle button has aria-expanded and aria-label
assert.match(deviceDetailPage, /aria-expanded=\{Boolean\(row\.pathExpanded\)\}/);
assert.match(deviceDetailPage, /aria-label=\{row\.pathExpanded \? 'Collapse path' : 'Expand path'\}/);

// 6. Toggle button onclick toggles the expanded state
assert.match(deviceDetailPage, /const next = new Set\(expandedDetections\);/);
assert.match(deviceDetailPage, /if \(next\.has\(idx\)\) next\.delete\(idx\);/);
assert.match(deviceDetailPage, /else next\.add\(idx\);/);
assert.match(deviceDetailPage, /expandedDetections = next;/);

// 7. Toggle shows arrow indicator (▲ when expanded, ▼ when collapsed)
assert.match(deviceDetailPage, /row\.pathExpanded \? '▲' : '▼'/);

// 8. CSS styles for detection path truncation and toggle
const styles = read('src/pages/DeviceDetailPage.svelte');
assert.match(styles, /\.detection-path-cell \{[\s\S]*?max-width: 400px;/);
assert.match(styles, /\.detection-path \{[\s\S]*?display: flex;/);
assert.match(styles, /\.detection-path code \{[\s\S]*?max-width: 360px;/);
assert.match(styles, /\.detection-path code \{[\s\S]*?white-space: nowrap;/);
assert.match(styles, /\.detection-path code \{[\s\S]*?overflow: hidden;/);
assert.match(styles, /\.detection-path code \{[\s\S]*?text-overflow: ellipsis;/);
assert.match(styles, /\.detection-path code\.expanded \{[\s\S]*?max-width: none;/);
assert.match(styles, /\.detection-path code\.expanded \{[\s\S]*?white-space: normal;/);
assert.match(styles, /\.detection-path-toggle \{[\s\S]*?width: 20px;/);
assert.match(styles, /\.detection-path-toggle \{[\s\S]*?height: 20px;/);
assert.match(styles, /\.detection-path-toggle:hover \{[\s\S]*?background: var\(--glass-surface-fill-hover\)/);

console.log('test-b095-ui-b3: PASS');