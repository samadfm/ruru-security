// SPDX-License-Identifier: AGPL-3.0-only
// Fails when document.write exists anywhere in console/src.
// document.write can replace page content and is an XSS risk, so it is
// banned from the console. Remove it from source instead of weakening this test.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const SRC = join(import.meta.dirname, '..', 'src');
const PATTERN = /document\.write/u;

function collectFiles(dir, list) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) collectFiles(full, list);
    else list.push(full);
  }
}

function main() {
  const files = [];
  collectFiles(SRC, files);

  const hits = [];
  for (const file of files) {
    const content = readFileSync(file, 'utf8');
    const lines = content.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const match = lines[i].match(PATTERN);
      if (match) hits.push(`${relative(SRC, file)}:${i + 1} ${match[0]}`);
    }
  }

  assert.strictEqual(
    hits.length,
    0,
    `Found document.write in console/src:\n  ${hits.join('\n  ')}\n` +
      'Remove document.write from source instead of weakening this test.',
  );

  console.log(`5550: scanned ${files.length} files under console/src - no document.write`);
}

main();
