#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Verifies repository LICENSE files and SPDX-License-Identifier headers on all
// source files per ADR-005 and T-034.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '..');

const REQUIRED_LICENSES = [
  { rel: 'LICENSE', mustContain: 'GNU AFFERO GENERAL PUBLIC LICENSE' },
  { rel: 'rules/LICENSE', mustContain: 'Apache License' },
  { rel: 'posture/LICENSE', mustContain: 'Apache License' },
  { rel: 'schema/LICENSE', mustContain: 'Apache License' },
];

const SOURCE_ROOTS = ['cmd', 'internal', 'console', 'scripts', 'posture', 'rules', 'schema'];
const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', '.svelte-kit', '.git']);
const SOURCE_EXTS = new Set(['.go', '.ts', '.js', '.mjs', '.svelte', '.css', '.ps1', '.yaml', '.yml']);
const EXTRA_FILES = new Set(['console/index.html']);

function expectedSPDX(relPosix) {
  if (
    relPosix.startsWith('rules/') ||
    relPosix.startsWith('posture/') ||
    relPosix.startsWith('schema/')
  ) {
    return 'Apache-2.0';
  }
  return 'AGPL-3.0-only';
}

function walk(dir, out) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, out);
      continue;
    }
    const relPosix = path.relative(repoRoot, full).split(path.sep).join('/');
    const ext = path.extname(entry.name).toLowerCase();
    if (SOURCE_EXTS.has(ext) || EXTRA_FILES.has(relPosix)) {
      out.push({ full, relPosix });
    }
  }
}

function main() {
  const failures = [];

  for (const lic of REQUIRED_LICENSES) {
    const full = path.join(repoRoot, lic.rel);
    if (!fs.existsSync(full)) {
      failures.push(`Missing required licence file: ${lic.rel}`);
      continue;
    }
    const text = fs.readFileSync(full, 'utf8');
    if (!text.includes(lic.mustContain)) {
      failures.push(`Licence file ${lic.rel} does not contain expected header "${lic.mustContain}"`);
    }
  }

  const files = [];
  for (const root of SOURCE_ROOTS) {
    walk(path.join(repoRoot, root), files);
  }
  files.sort((a, b) => a.relPosix.localeCompare(b.relPosix));

  for (const file of files) {
    const want = expectedSPDX(file.relPosix);
    const head = fs.readFileSync(file.full, 'utf8').split(/\r?\n/).slice(0, 6).join('\n');
    const marker = `SPDX-License-Identifier: ${want}`;
    if (!head.includes(marker)) {
      failures.push(`${file.relPosix}: missing "${marker}" in top 6 lines`);
    }
  }

  if (failures.length > 0) {
    console.error(`SPDX / licence check FAILED (${failures.length} issue(s)):`);
    for (const msg of failures) {
      console.error(`  - ${msg}`);
    }
    process.exit(1);
  }

  console.log(
    `Verified ${REQUIRED_LICENSES.length} LICENSE files and ${files.length} source file SPDX headers.`
  );
}

main();
