// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: no hardcoded hex colours inside style attributes in console
// components. Colours must come from CSS custom properties (tokens), not literal
// inline values. Colours set through Svelte bindings (for example an MSP brand
// colour with a default) are data driven expressions, not static inline colours,
// so expression contents are excluded from the scan.

import { readFileSync, readdirSync } from 'fs';
import { join, extname, relative } from 'path';

const COMPONENTS_DIR = join('src', 'components');

const HEX_COLOUR = /#[0-9a-fA-F]{3,8}\b/g;
const STYLE_ATTR = /style\s*=\s*(["'])(.*?)\1/g;
const SVELTE_EXPRESSION = /\{[^}]*\}/g;

function findSvelteFiles(dir) {
  const files = [];
  function walk(d) {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const full = join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (extname(entry.name) === '.svelte') files.push(full);
    }
  }
  walk(dir);
  return files;
}

function lineNumber(content, index) {
  return content.slice(0, index).split('\n').length;
}

function main() {
  let hasErrors = false;
  let checked = 0;
  const files = findSvelteFiles(COMPONENTS_DIR);

  for (const file of files) {
    const content = readFileSync(file, 'utf-8');
    for (const match of content.matchAll(STYLE_ATTR)) {
      checked++;
      // Strip Svelte expressions: dynamic bindings are not static inline colours.
      const literal = match[2].replace(SVELTE_EXPRESSION, '');
      for (const colour of literal.matchAll(HEX_COLOUR)) {
        hasErrors = true;
        console.error(
          `FAIL: ${relative(process.cwd(), file)}:${lineNumber(content, match.index)} hardcoded hex colour "${colour[0]}" in style attribute`
        );
      }
    }
  }

  console.log(`Scanned ${checked} style attributes across ${files.length} component files`);

  if (hasErrors) {
    console.error('FAIL: hardcoded hex colours found inside style attributes');
    console.error('Use CSS custom properties (tokens) instead of inline hex colours');
    process.exit(1);
  }

  console.log('PASS: No hardcoded hex colours inside style attributes in console components');
  process.exit(0);
}

main();
