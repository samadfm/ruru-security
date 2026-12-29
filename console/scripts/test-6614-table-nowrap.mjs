// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: table cells for status, date and id columns use white-space: nowrap
// so they never wrap, and the table wrapper scrolls horizontally on narrow screens.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const tableFile = path.join(root, 'src', 'lib', 'ui', 'Table.svelte');
const cssFile = path.join(root, 'src', 'styles', 'glass.css');

const tableContent = fs.readFileSync(tableFile, 'utf8');
const cssContent = fs.readFileSync(cssFile, 'utf8');

// Table component must expose a nowrap option on columns.
assert.match(
  tableContent,
  /nowrap\?: boolean;/,
  `${tableFile} must declare a nowrap option on the Column interface.`,
);

// Table cells must receive the nowrap class when the column opts in.
assert.match(
  tableContent,
  /column\.nowrap\s*\?\s*'nowrap'/,
  `${tableFile} must apply the nowrap class to cells of nowrap columns.`,
);

// CSS must prevent wrapping on nowrap table cells.
assert.match(
  cssContent,
  /\.glass-table\s+td\.nowrap\s*\{\s*white-space:\s*nowrap/,
  `${cssFile} must set white-space: nowrap on .glass-table td.nowrap.`,
);

// Table wrapper must allow horizontal scrolling on narrow screens.
assert.match(
  cssContent,
  /\.glass-table-wrap\s*\{\s*[^}]*overflow-x:\s*auto/,
  `${cssFile} must set overflow-x: auto on .glass-table-wrap so tables scroll horizontally.`,
);

console.log('test-6614-table-nowrap: PASS');
