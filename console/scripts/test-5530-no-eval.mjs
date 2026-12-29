// SPDX-License-Identifier: AGPL-3.0-only
// Fails when eval() or new Function() exists anywhere in console/src.
// Dynamic code execution is never allowed in the console. Remove it from
// source instead of weakening this test.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const SRC = join(import.meta.dirname, '..', 'src');
const PATTERNS = [/\beval\s*\(/u, /\bnew\s+Function\s*\(/u];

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
      for (const pattern of PATTERNS) {
        const match = lines[i].match(pattern);
        if (match) hits.push(`${relative(SRC, file)}:${i + 1} ${match[0]}`);
      }
    }
  }

  assert.strictEqual(
    hits.length,
    0,
    `Found dynamic code execution in console/src:\n  ${hits.join('\n  ')}\n` +
      'Remove eval() and new Function() from source instead of weakening this test.',
  );

  console.log(`5530: scanned ${files.length} files under console/src - no eval() or new Function()`);
}

main();
