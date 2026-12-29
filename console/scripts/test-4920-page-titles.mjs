// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: every page under console/src/pages must show a page title or
// a heading element so the admin always knows which page they are on. Fails if
// any page loses its title or heading.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const PAGES = join(import.meta.dirname, '..', 'src', 'pages');

const PAGE_TITLE = /<PageHeader[\s\S]{0,300}?title=/;
const CARD_HEADING = /<Card[\s\S]{0,200}?heading=/;
const HEADING = /<h[1-6][\s>]/;

function main() {
  const files = readdirSync(PAGES)
    .filter((name) => name.endsWith('.svelte'))
    .sort();

  const missing = [];
  for (const name of files) {
    const content = readFileSync(join(PAGES, name), 'utf8');
    const hasTitle =
      PAGE_TITLE.test(content) ||
      CARD_HEADING.test(content) ||
      HEADING.test(content);
    if (!hasTitle) missing.push(name);
  }

  assert.strictEqual(
    missing.length,
    0,
    `Pages missing a title or heading element under console/src/pages:\n  ${missing.join('\n  ')}\n` +
      'Add a PageHeader title, a Card heading, or an h1-h6 element to each page.',
  );

  console.log(`test-4920-page-titles: PASS - ${files.length} pages each have a title or heading element`);
}

main();
