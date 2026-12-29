// SPDX-License-Identifier: AGPL-3.0-only
// No debugger statement may be checked into console source. Fails if one is added.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..', 'src');
const files = [];

function collect(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collect(full);
    } else if (entry.name.endsWith('.svelte') || entry.name.endsWith('.ts') || entry.name.endsWith('.js')) {
      files.push(full);
    }
  }
}

collect(root);

assert.ok(files.length > 0, 'expected source files under console/src');

const debuggerStatement = /\bdebugger\b/;

for (const file of files) {
  const content = fs.readFileSync(file, 'utf8');
  assert.ok(
    !debuggerStatement.test(content),
    `${path.relative(root, file)} must not contain a debugger statement`
  );
}

console.log(`No debugger statements in ${files.length} files under console/src`);
