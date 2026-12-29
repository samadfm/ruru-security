// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: every file in console/scripts must start with the SPDX
// licence comment so every console script carries the same licence statement.
// Fails if any file loses its first-line SPDX header.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const SCRIPTS = join(import.meta.dirname);
const SPDX = '// SPDX-License-Identifier: AGPL-3.0-only';

function main() {
  const files = [];
  for (const name of readdirSync(SCRIPTS)) {
    const full = join(SCRIPTS, name);
    if (statSync(full).isFile()) files.push(name);
  }
  files.sort();

  const missing = [];
  for (const name of files) {
    const content = readFileSync(join(SCRIPTS, name), 'utf8');
    const firstLine = content.split('\n')[0];
    if (firstLine !== SPDX) missing.push(name);
  }

  assert.strictEqual(
    missing.length,
    0,
    `Files in console/scripts missing the SPDX header as the first line:\n  ${missing.join('\n  ')}\n` +
      'Add "// SPDX-License-Identifier: AGPL-3.0-only" as the first line of each file.',
  );

  console.log(`test-4930-spdx-headers: PASS - ${files.length} scripts each start with the SPDX licence comment`);
}

main();
