// SPDX-License-Identifier: AGPL-3.0-only
// Shell topbar keeps a Sign out label in the user menu so a signed-in user can
// always end their session. Removing the label fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'lib', 'ui', 'Topbar.svelte');
const content = fs.readFileSync(file, 'utf8');

// The shell topbar user menu must render a Sign out button.
assert.match(
  content,
  /onclick=\{onSignOut\}>Sign out<\/button>/,
  'Topbar.svelte shell user menu must have a Sign out button',
);

// The label must stay sentence case and not be capitalised.
assert.ok(
  !content.includes('>Sign Out</button>'),
  'Topbar.svelte must not use capitalised Sign Out label',
);

console.log('test-5180-logout-button: PASS');
