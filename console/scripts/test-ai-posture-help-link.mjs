// SPDX-License-Identifier: AGPL-3.0-only
// The AI posture help drawer must not contain a dead link that does nothing.
// The learn more link pointed at #/devices, which only changes the URL hash
// and never navigates, so it was removed. Fails if the dead link returns or
// if PageHelpButton stops guarding the link.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const help = read('src/lib/help/ai-posture.ts');

// The AI posture help must still describe what the page does and how it works.
assert.match(help, /title: 'AI posture'/, 'ai-posture.ts must title the AI posture help');
assert.match(help, /what:/, 'ai-posture.ts must say what the page does');
assert.match(help, /how:/, 'ai-posture.ts must say how it works');
assert.match(help, /tasks:/, 'ai-posture.ts must list common tasks');
assert.match(help, /MIT AI Risk Repository/, 'ai-posture.ts must reference the MIT AI Risk Repository');

// The dead help link must be gone: no learn more entry and no hash link.
assert.doesNotMatch(help, /learnMore/, 'ai-posture.ts must not contain a learnMore link');
assert.doesNotMatch(help, /#\/devices/, 'ai-posture.ts must not link to #/devices');

const button = read('src/lib/ui/PageHelpButton.svelte');

// PageHelpButton must only render the learn more link when a page defines one,
// so pages without a link render no dead anchor.
assert.match(button, /\{#if help\.learnMore\}/, 'PageHelpButton must render the learn more link only when defined');
assert.match(button, /\{\/if\}/, 'PageHelpButton must close the conditional learn more link');

console.log('test-ai-posture-help-link: PASS');
