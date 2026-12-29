// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Svelte {@html} directive must not be used in console/src.
// It is banned by ESLint (svelte/no-at-html-tags) because raw HTML injection
// is an XSS risk. If a legitimate use is ever added, it must be listed in
// ALLOWED_HTML below with a reason, and this test must be updated.
// Fails if any {@html} directive is found that is not in the allow list.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const SRC = join('src');

// Allow list of {@html} directive uses. Each entry lists the file, line, and
// reason the use is permitted. Empty: no {@html} use is permitted today.
const ALLOWED_HTML = [];

function scanForHtml(dir, results) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      scanForHtml(full, results);
    } else if (entry.name.endsWith('.svelte')) {
      const content = readFileSync(full, 'utf8');
      let match;
      const re = /\{@html\b/g;
      while ((match = re.exec(content)) !== null) {
        const line = content.slice(0, match.index).split('\n').length;
        results.push({ file: full, line });
      }
    }
  }
  return results;
}

const usages = scanForHtml(SRC, []);

let failed = false;
for (const u of usages) {
  const allowed = ALLOWED_HTML.some(
    (a) => a.file === u.file && a.line === u.line,
  );
  if (!allowed) {
    console.error(
      `FAIL: ${u.file}:${u.line} uses the {@html} directive but it is not in the allow list`,
    );
    failed = true;
  }
}

if (failed) {
  console.error('\nRemove the {@html} directive or add it to ALLOWED_HTML with a reason.');
  process.exit(1);
}

console.log('test-5540-no-innerhtml: PASS - no {@html} directive usage in console/src');
