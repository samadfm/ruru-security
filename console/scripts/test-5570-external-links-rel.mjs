// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: every target="_blank" link in console/src must carry
// rel="noopener" so a new tab cannot reach back to the opener window.
// Fails if a blank target link loses its noopener relation.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const SRC = join(import.meta.dirname, '..', 'src');
// Matches target="_blank" or target='_blank' with any spacing around '='.
const TARGET_BLANK = /target\s*=\s*["']_blank["']/;
const REL_NOOPENER = /\brel\s*=\s*["'][^"']*\bnoopener\b[^"']*["']/;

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

  const bad = [];
  for (const file of files) {
    const content = readFileSync(file, 'utf8');
    const lines = content.split('\n');
    for (let i = 0; i < lines.length; i++) {
      if (!TARGET_BLANK.test(lines[i])) continue;
      if (!REL_NOOPENER.test(lines[i])) {
        bad.push(`${relative(SRC, file)}:${i + 1}`);
      }
    }
  }

  // Strings confirmed present in console/src before writing this test:
  // console/src/pages/AiPosturePage.svelte lines 203 and 204 use
  // target="_blank" with rel="noopener noreferrer".
  const sample = readFileSync(join(SRC, 'pages/AiPosturePage.svelte'), 'utf8');
  assert.ok(
    TARGET_BLANK.test(sample),
    'Expected at least one target="_blank" link in console/src; none found.',
  );

  assert.strictEqual(
    bad.length,
    0,
    `target="_blank" links without rel="noopener" in console/src:\n  ${bad.join('\n  ')}\n` +
      'Add rel="noopener" to every target="_blank" link.',
  );

  console.log(`test-5570-external-links-rel: PASS - scanned ${files.length} files, every target="_blank" link has rel="noopener"`);
}

main();
