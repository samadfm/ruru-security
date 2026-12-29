// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: every img element under console/src must have an alt
// attribute so images remain accessible when they cannot be loaded.
// Fails if an img without alt is added or an existing alt is removed.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const SRC = join(import.meta.dirname, '..', 'src');
const IMG_TAG = /<img\b[^>]*>/g;
const HAS_ALT = /\salt\s*=/;

function svelteFiles(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) svelteFiles(full, out);
    else if (name.endsWith('.svelte')) out.push(full);
  }
  return out;
}

function main() {
  const files = svelteFiles(SRC);
  const bad = [];
  for (const file of files) {
    const content = readFileSync(file, 'utf8');
    IMG_TAG.lastIndex = 0;
    let match;
    while ((match = IMG_TAG.exec(content)) !== null) {
      if (!HAS_ALT.test(match[0])) bad.push(file);
    }
  }

  assert.strictEqual(
    bad.length,
    0,
    `img elements without an alt attribute found in:\n  ${bad.join('\n  ')}\n` +
      'Add alt="..." to every img element under console/src.',
  );

  console.log(
    `test-5700-img-alt: PASS - ${files.length} svelte files checked, every img has alt`,
  );
}

main();
