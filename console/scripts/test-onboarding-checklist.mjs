// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const checklistSrc = fs.readFileSync(
  path.join(root, 'src/lib/ui/OnboardingChecklist.svelte'),
  'utf8'
);
const dashboardSrc = fs.readFileSync(
  path.join(root, 'src/pages/DashboardPage.svelte'),
  'utf8'
);
const uiIndexSrc = fs.readFileSync(
  path.join(root, 'src/lib/ui/index.ts'),
  'utf8'
);
const helpSrc = fs.readFileSync(
  path.join(root, 'src/lib/help/dashboard.ts'),
  'utf8'
);
const appSrc = fs.readFileSync(
  path.join(root, 'src/App.svelte'),
  'utf8'
);

// OnboardingChecklist component checks
assert.match(checklistSrc, /OnboardingStep/);
assert.match(checklistSrc, /onDismiss/);
assert.match(checklistSrc, /progressPercent/);
assert.match(checklistSrc, /completedCount/);
assert.match(checklistSrc, /totalCount/);
assert.match(checklistSrc, /dismissed/);
assert.match(checklistSrc, /step-done/);
assert.match(checklistSrc, /step-pending/);
assert.match(checklistSrc, /getStatusIcon/);
assert.match(checklistSrc, /getStatusClass/);
assert.match(checklistSrc, /InfoTip/);
assert.match(checklistSrc, /onboarding-checklist/);
assert.match(checklistSrc, /onboarding-progress/);
assert.match(checklistSrc, /onboarding-steps/);
assert.match(checklistSrc, /onboarding-step/);
assert.match(checklistSrc, /progress-bar/);
assert.match(checklistSrc, /progress-fill/);

// DashboardPage integration checks
assert.match(dashboardSrc, /OnboardingChecklist/);
assert.match(dashboardSrc, /onboardingDismissed/);
assert.match(dashboardSrc, /onboardingSteps/);
assert.match(dashboardSrc, /loadDismissedState/);
assert.match(dashboardSrc, /dismissOnboarding/);
assert.match(dashboardSrc, /onMount/);
assert.match(dashboardSrc, /setupStatus/);
assert.match(dashboardSrc, /currentUserEmail/);
assert.match(dashboardSrc, /create-client/);
assert.match(dashboardSrc, /enroll-device/);
assert.match(dashboardSrc, /setup-email/);
assert.match(dashboardSrc, /check-posture/);
assert.match(dashboardSrc, /posture_measured/);
assert.match(dashboardSrc, /smtp_configured/);
assert.match(dashboardSrc, /effectiveClients.length > 0/);
assert.match(dashboardSrc, /devices.length > 0/);
assert.match(dashboardSrc, /devices.some/);
assert.match(dashboardSrc, /localStorage/);

// UI index export checks
assert.match(uiIndexSrc, /OnboardingChecklist/);
assert.match(uiIndexSrc, /OnboardingStep/);

// Help content checks
assert.match(helpSrc, /onboarding checklist/);
assert.match(helpSrc, /four steps/);
assert.match(helpSrc, /dismissed per user/);

// App.svelte prop passing checks
assert.match(appSrc, /setupStatus=\{setupStatus\}/);
assert.match(appSrc, /currentUserEmail=\{currentUser\?\.\s*email\s*\?\?\s*''\}/);

console.log('Onboarding checklist tests passed.');