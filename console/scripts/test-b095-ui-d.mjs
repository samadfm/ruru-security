// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for B-095 UI-D: Client policy assignment UI.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const clientDetailPage = read('src/pages/ClientDetailPage.svelte');

// 1. Policy tab loads templates and assignment via API
assert.match(clientDetailPage, /loadPolicyTemplatesAndAssignment/);
assert.match(clientDetailPage, /ruruApi\.listPolicyTemplates/);
assert.match(clientDetailPage, /ruruApi\.getClientPolicyAssignment/);

// 2. Shows loading skeleton/state while loading
assert.match(clientDetailPage, /policyAssignLoading/);
assert.match(clientDetailPage, /Loading policy templates/);

// 3. Shows error state with Retry button
assert.match(clientDetailPage, /policyAssignError/);
assert.match(clientDetailPage, /Retry/);
assert.match(clientDetailPage, /onclick=\{loadPolicyTemplatesAndAssignment\}/);

// 4. When assigned, shows current template with details
assert.match(clientDetailPage, /policyAssignment\.assigned/);
assert.match(clientDetailPage, /Assigned policy/);
assert.match(clientDetailPage, /getTemplateName/);
assert.match(clientDetailPage, /template_version/);
assert.match(clientDetailPage, /assigned_by/);
assert.match(clientDetailPage, /assigned_at/);

// 5. Dropdown to select another template (built-in or custom)
assert.match(clientDetailPage, /policy-template-select/);
assert.match(clientDetailPage, /label="Select policy template"/);
assert.match(clientDetailPage, /policyTemplates\.map/);
assert.match(clientDetailPage, /is_builtin.*Built-in.*Custom/);
assert.match(clientDetailPage, /bind:value=\{selectedTemplateId\}/);

// 6. Assign selected template button with passkey step-up
assert.match(clientDetailPage, /assignPolicyTemplate/);
assert.match(clientDetailPage, /performPasskeyStepUp/);
// Step up for policy assignment lives in the api client since task 126 and is bound by the server.
assert.match(read('src/lib/api.ts'), /performPasskeyStepUp\('policy\.assign'/);
assert.match(clientDetailPage, /ruruApi\.setClientPolicyAssignment/);

// 7. Create policy and assign button opens create form
assert.match(clientDetailPage, /Create policy and assign/);
assert.match(clientDetailPage, /openCreateTemplate/);
assert.match(clientDetailPage, /showCreateTemplate/);

// 8. Create template modal with all editor tabs
assert.match(clientDetailPage, /<Modal /);
assert.match(clientDetailPage, /title="Create new policy template"/);
assert.match(clientDetailPage, /templateTabs/);
assert.match(clientDetailPage, /Threat prevention/);
assert.match(clientDetailPage, /Firewall/);
assert.match(clientDetailPage, /Attack surface reduction/);
assert.match(clientDetailPage, /Exclusions/);
assert.match(clientDetailPage, /Agent/);
assert.match(clientDetailPage, /Vault extension/);
assert.match(clientDetailPage, /Application control/);

// 9. Defender settings in create template form
assert.match(clientDetailPage, /Real time protection/);
assert.match(clientDetailPage, /Behavior monitoring/);
assert.match(clientDetailPage, /Cloud delivered protection/);
assert.match(clientDetailPage, /PUA blocking/);
assert.match(clientDetailPage, /Network Protection/);
assert.match(clientDetailPage, /SmartScreen/);
assert.match(clientDetailPage, /Cloud block level/);
assert.match(clientDetailPage, /Scheduled scan/);
assert.match(clientDetailPage, /Signature update interval/);
assert.match(clientDetailPage, /Controlled folder access/);

// 10. Firewall settings
assert.match(clientDetailPage, /Domain profile/);
assert.match(clientDetailPage, /Private profile/);
assert.match(clientDetailPage, /Public profile/);

// 11. ASR rules
assert.match(clientDetailPage, /asrRules/);
assert.match(clientDetailPage, /Off.*Audit.*Block/);

// 12. Exclusions (path, extension, process)
assert.match(clientDetailPage, /Path exclusions/);
assert.match(clientDetailPage, /Extension exclusions/);
assert.match(clientDetailPage, /Process exclusions/);
assert.match(clientDetailPage, /Add path/);
assert.match(clientDetailPage, /Add extension/);
assert.match(clientDetailPage, /Add process/);

// 13. Agent settings
assert.match(clientDetailPage, /Tray visible/);
assert.match(clientDetailPage, /Scan permissions/);
assert.match(clientDetailPage, /Update channel/);

// 14. Vault extension settings
assert.match(clientDetailPage, /Manage vault extension deployment/);
assert.match(clientDetailPage, /Deploy Ruru browser extension/);

// 15. Passkey step-up flow for create template
assert.match(clientDetailPage, /prepareCreateTemplatePasskey/);
assert.match(clientDetailPage, /policy_template\.create/);
assert.match(clientDetailPage, /createTemplateAwaitingPasskey/);
assert.match(clientDetailPage, /createTemplateStepUp/);
assert.match(clientDetailPage, /saveCreateTemplate/);
assert.match(clientDetailPage, /ruruApi\.createPolicyTemplate/);

// 16. Honest empty state when no policy assigned
assert.match(clientDetailPage, /No policy assigned to your Company/);
assert.match(clientDetailPage, /default Recommended template/);

// 17. InfoTip tooltips on settings
assert.match(clientDetailPage, /InfoTip/);

// 18. Cancel button in create template modal
assert.match(clientDetailPage, /closeCreateTemplate/);
assert.match(clientDetailPage, /Cancel/);

// review 8: script.run step up binds sorted target ids and a params hash, software.install binds the installer hash
const apiTs = read('src/lib/api.ts');
assert.match(apiTs, /performPasskeyStepUp\('script\.run', \{[^}]*target_ids: targetIds[^}]*params_sha256: paramsSha256/s);
assert.match(apiTs, /export function stableStringify/);
assert.match(apiTs, /performPasskeyStepUp\('software\.install', \{[^}]*installer_sha256: payload\.installer_sha256\.trim\(\)\.toLowerCase\(\)/s);
assert.match(apiTs, /deviceIds\.map\(\(d\) => d\.trim\(\)\.toLowerCase\(\)\)\.sort\(\)/);

console.log('test-b095-ui-d: PASS');