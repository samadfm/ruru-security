// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: no file under console/src may contain the FIXME marker.
// FIXME marks unfinished work. A marker left in source fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const srcRoot = path.join(import.meta.dirname, '../src');

function walkFiles(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walkFiles(full));
    } else {
      files.push(full);
    }
  }
  return files;
}

for (const file of walkFiles(srcRoot)) {
  const source = fs.readFileSync(file, 'utf8');
  assert.ok(
    !source.includes('FIXME'),
    `${file} must not contain a FIXME marker`,
  );
}

console.log('test-5690-no-todo-markers: PASS');
