// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/ScriptLibraryPage.svelte'), 'utf8');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');
const appSrc = fs.readFileSync(path.join(root, 'src/App.svelte'), 'utf8');

// The page is real: it lists scripts and can create, edit and delete custom ones.
assert.match(pageSrc, /ruruApi\.listScriptLibrary\(/);
assert.match(pageSrc, /ruruApi\.createScriptLibrary\(/);
assert.match(pageSrc, /ruruApi\.updateScriptLibrary\(/);
assert.match(pageSrc, /ruruApi\.deleteScriptLibrary\(/);
assert.match(pageSrc, /ruruApi\.createScriptVersion\(/);
assert.match(pageSrc, /ruruApi\.listScriptVersions\(/);
assert.match(pageSrc, /ruruApi\.listScriptExecutions\(/);
assert.match(pageSrc, /ruruApi\.createScriptRunCommand\(/);

// Script type supports PowerShell and shell, and the body is required.
assert.match(pageSrc, /value: 'powershell'/);
assert.match(pageSrc, /value: 'bash'/);
assert.match(pageSrc, /Script body/);

// Limits come from the same values the server enforces.
assert.match(pageSrc, /SCRIPT_LIMITS\.name/);
assert.match(pageSrc, /SCRIPT_LIMITS\.description/);
assert.match(pageSrc, /SCRIPT_LIMITS\.content/);
assert.match(pageSrc, /maxlength=\{SCRIPT_LIMITS\.name\}/);
assert.match(pageSrc, /maxlength=\{SCRIPT_LIMITS\.description\}/);
assert.match(pageSrc, /maxlength=\{SCRIPT_LIMITS\.content\}/);
assert.match(apiSrc, /export const SCRIPT_LIMITS = \{[\s\S]*?name: 128,[\s\S]*?description: 2000,[\s\S]*?content: 200000,/);

// Create must send the owning Client (tenant_id) because the server requires it.
assert.match(apiSrc, /createScriptLibrary:[\s\S]*?tenant_id: payload\.tenant_id\.trim\(\)/);
assert.match(pageSrc, /tenant_id: formTenantId/);
// Library CRUD must not ask for an action step-up the server does not offer.
assert.doesNotMatch(apiSrc, /performPasskeyStepUp\('script_library\./);
// Running code on a device still uses the passkey step-up path.
assert.match(apiSrc, /createScriptRunCommand:[\s\S]*?performPasskeyStepUp\('script\.run'/);

// Targets include one device or every device in a site group.
assert.match(pageSrc, /targetMode = \$state<'device' \| 'site'>/);
assert.match(pageSrc, /clientDevices\.filter\(\(d\) => d\.site_id === runSiteId\)/);
assert.match(pageSrc, /ruruApi\.listClientSites\(/);

// Execution list shows status, exit code and output, with a Show more control.
assert.match(pageSrc, /OUTPUT_PREVIEW_CHARS/);
assert.match(pageSrc, /Show more/);
assert.match(pageSrc, /Show less/);
assert.match(pageSrc, /label: 'Status'/);
assert.match(pageSrc, /label: 'Exit code'/);
assert.match(pageSrc, /label: 'Output'/);
assert.match(pageSrc, /slice\(0, OUTPUT_PREVIEW_CHARS\)/);

// Every field has an info tip.
assert.ok((pageSrc.match(/\btip=/g) ?? []).length >= 10, 'each setting needs an InfoTip');

// No em dashes in user facing console text and no stale Preview gate.
assert.ok(!pageSrc.includes('\u2014'), 'page text must not use em dashes');

const scriptNavBlock = appSrc.match(/\{\s*key: 'script-library',[\s\S]*?\n[ ]{4}\},/);
assert.ok(scriptNavBlock, 'script-library nav item must exist');
assert.doesNotMatch(scriptNavBlock[0], /badge: 'Preview'/);
assert.doesNotMatch(scriptNavBlock[0], /featureFlag: 'software_install'/);

console.log('Script library UI checks passed.');
