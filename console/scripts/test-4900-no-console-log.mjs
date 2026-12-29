// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: no console.log calls anywhere in console/src.
// console.log leaks debug output to the browser console and must not ship.
// Adding a console.log call anywhere under console/src fails this test.

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, extname } from 'node:path';

const SRC_DIR = join(import.meta.dirname, '..', 'src');
const CONSOLE_LOG = /console\s*\.\s*log/g;
const TEXT_EXTS = new Set(['.svelte', '.ts', '.js', '.mjs']);

function findTextFiles(dir) {
  const files = [];
  function walk(d) {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const full = join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (TEXT_EXTS.has(extname(entry.name))) files.push(full);
    }
  }
  walk(dir);
  return files;
}

function lineNumber(content, index) {
  return content.slice(0, index).split('\n').length;
}

function main() {
  const files = findTextFiles(SRC_DIR);
  let found = 0;

  for (const file of files) {
    const content = readFileSync(file, 'utf8');
    for (const match of content.matchAll(CONSOLE_LOG)) {
      found++;
      console.error(
        `FAIL: ${file}:${lineNumber(content, match.index)} contains console.log call`,
      );
    }
  }

  assert.strictEqual(
    found,
    0,
    `console/src must not contain any console.log calls, found ${found}`,
  );

  console.log(`Scanned ${files.length} files in console/src, no console.log calls`);
  console.log('test-4900-no-console-log: PASS');
}

main();
