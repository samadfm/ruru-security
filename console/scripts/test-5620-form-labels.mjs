// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the shared Input component renders a label element for its
// label prop. Fails if the label element is removed from Input.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const inputPath = path.resolve(__dirname, '../src/lib/ui/Input.svelte');
const source = fs.readFileSync(inputPath, 'utf-8');

assert.ok(source.includes('<label'), 'Input.svelte must render a label element');
assert.ok(source.includes('for={id}'), 'Input.svelte label must bind for to the input id');

console.log('PASS: shared Input component renders a label element');
