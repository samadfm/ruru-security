// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for the AI risk controls catalog page and API helper.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const api = read('src/lib/api.ts');
const page = read('src/pages/AiPosturePage.svelte');
const help = read('src/lib/help/ai-posture.ts');

assert.match(api, /export interface ApiAIRiskControl/);
assert.match(api, /risk_domain: string;/);
assert.match(api, /severity: 'low' \| 'medium' \| 'high' \| string;/);
assert.match(api, /check: string;/);
assert.match(api, /remediation: string;/);
assert.match(api, /export interface ApiAIRiskControlsResponse/);
assert.match(api, /export function getAIRiskControls\(\): Promise<ApiAIRiskControlsResponse>/);
assert.match(api, /\/api\/v1\/ai-posture\/controls/);

assert.match(page, /import \{[\s\S]*getAIRiskControls[\s\S]*getClientAIPosture[\s\S]*\} from '\.\.\/lib\/api'/);
assert.match(page, /risk_domains/);
assert.match(page, /risk_domain/);
assert.match(page, /<Table/);
assert.match(page, /StatusPill/);
assert.match(page, /Pass/);
assert.match(page, /Fail/);
assert.match(page, /Not checked/);
assert.match(page, /control\.check === 'manual'/);
assert.doesNotMatch(page, /airiskrepo/i);
assert.match(page, /genai\.owasp\.org/);
assert.match(page, /MIT AI Risk Repository/);
assert.match(page, /What to do/);
assert.match(page, /How it is checked/);

assert.match(help, /risk domain/);
assert.match(help, /MIT AI Risk Repository/);

console.log('test-ai-risk-controls-ui: PASS');
