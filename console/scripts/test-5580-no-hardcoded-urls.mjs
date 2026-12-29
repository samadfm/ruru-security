// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: no hardcoded http://localhost or http://127.0.0.1 URLs in console/src.
// Console code reaches the server through the configured API base so the
// console works from any client machine, not only from the server itself.
// A hardcoded loopback URL anywhere in console/src fails this test.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, extname, relative } from 'node:path';

const SRC_DIR = join(import.meta.dirname, '..', 'src');
const TEXT_EXTS = new Set(['.svelte', '.ts', '.js', '.mjs']);
const LOOPBACK_URL = /http:\/\/(localhost|127\.0\.0\.1)(:\d+)?\b/g;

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

// Remove /* ... */ block comments and // line comments so a loopback URL
// inside a comment is not reported as a hardcoded string literal.
function stripComments(content) {
  let out = '';
  let i = 0;
  while (i < content.length) {
    const two = content.slice(i, i + 2);
    if (two === '/*') {
      const end = content.indexOf('*/', i + 2);
      if (end === -1) return out;
      i = end + 2;
    } else if (two === '//' && (i === 0 || content[i - 1] !== ':')) {
      const end = content.indexOf('\n', i + 2);
      if (end === -1) return out + '\n';
      i = end + 1;
    } else {
      out += content[i];
      i++;
    }
  }
  return out;
}

function main() {
  const files = findTextFiles(SRC_DIR);
  const hits = [];

  for (const file of files) {
    const content = stripComments(readFileSync(file, 'utf8'));
    let match;
    LOOPBACK_URL.lastIndex = 0;
    while ((match = LOOPBACK_URL.exec(content)) !== null) {
      const lineNumber = content.slice(0, match.index).split('\n').length;
      hits.push(`${relative(SRC_DIR, file)}:${lineNumber} ${match[0]}`);
    }
  }

  assert.strictEqual(
    hits.length,
    0,
    `Found hardcoded http://localhost or http://127.0.0.1 URLs in console/src:\n  ${hits.join('\n  ')}\n` +
      'Use the configured API base instead of a hardcoded loopback URL; do not weaken this test.',
  );

  console.log(`Scanned ${files.length} files in console/src - no hardcoded http://localhost or http://127.0.0.1 URLs`);
  console.log('test-5580-no-hardcoded-urls: PASS');
}

main();
