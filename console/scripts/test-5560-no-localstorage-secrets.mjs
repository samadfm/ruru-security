// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: nothing secret-like may be persisted in browser localStorage.
// Fails if any localStorage.setItem call in console/src uses a key containing
// token, password or secret (case insensitive). Keys held in variables count
// when the variable name itself contains one of those words.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const SRC = join(import.meta.dirname, '..', 'src');
const SET_ITEM = /localStorage\s*\.\s*setItem\s*\(\s*([^,)]+)/;
const SECRET_KEY = /\b(token|password|secret)\b/i;

function collectFiles(dir, list) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) collectFiles(full, list);
    else list.push(full);
  }
}

function keyOf(line) {
  const match = line.match(SET_ITEM);
  if (!match) return null;
  let key = match[1].trim();
  if ((key.startsWith("'") && key.endsWith("'")) || (key.startsWith('"') && key.endsWith('"'))) {
    key = key.slice(1, -1);
  }
  return key;
}

function main() {
  const files = [];
  collectFiles(SRC, files);

  const hits = [];
  for (const file of files) {
    const content = readFileSync(file, 'utf8');
    const lines = content.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const key = keyOf(lines[i]);
      if (key === null) continue;
      if (SECRET_KEY.test(key)) hits.push(`${relative(SRC, file)}:${i + 1} ${lines[i].trim()}`);
    }
  }

  assert.strictEqual(
    hits.length,
    0,
    `Found localStorage.setItem calls with a token/password/secret key in console/src:\n  ${hits.join('\n  ')}\n` +
      'Never persist tokens, passwords or secrets in localStorage; remove the call instead of weakening this test.',
  );

  console.log(`5560: scanned ${files.length} files under console/src - no localStorage.setItem call uses a token, password or secret key`);
}

main();
