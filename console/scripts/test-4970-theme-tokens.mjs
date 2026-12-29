// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console styles must define a background colour CSS variable
// so every surface themes from one token instead of hardcoded colours.

import { readFileSync } from 'fs';
import { join } from 'path';

const GLASS_CSS = join('src', 'styles', 'glass.css');
const BACKGROUND_TOKEN = '--glass-bg-deep';

function main() {
  let hasErrors = false;

  console.log(`Reading ${GLASS_CSS}...`);
  const css = readFileSync(GLASS_CSS, 'utf-8');

  if (!css.includes(BACKGROUND_TOKEN)) {
    console.error(`FAIL: ${GLASS_CSS} does not define background colour variable ${BACKGROUND_TOKEN}`);
    hasErrors = true;
  } else {
    console.log(`PASS: ${GLASS_CSS} defines background colour variable ${BACKGROUND_TOKEN}`);
  }

  if (hasErrors) {
    process.exit(1);
  }
  console.log('PASS: theme token check passed');
  process.exit(0);
}

main();
