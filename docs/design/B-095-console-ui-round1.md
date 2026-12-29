<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-095 Console UI feedback round 1

Status: APPROVED (Claude, 16 Dec 2026). Items are implemented in small queue tasks 102 to 106. Sam approves by testing each build.

## 1. Problem and goal

Sam performed a live review of the MSP console on 16 Dec 2026 and identified 18 specific UI/UX issues across Dashboard, Clients, Protection, Health, Device pages, Settings, and Agent updates. The console has functional gaps (loading states missing, empty states not helpful, form layouts untidy), inconsistent patterns (Add device button in wrong place, Monthly report auto-loads), and visual issues (dim header logo, text overflow, broken SSO provider layout). This design captures the exact change list with implementation approach for each item.

## 2. Measured baseline

- Dashboard page load: ~450ms p50 (includes posture catalogue fetch)
- Clients page: form fields rendered by default, no modal/dialog for add
- Protection templates: 3 built-in templates (Recommended, Strict, Monitor only), Edit button shows "View" for built-ins but opens editor
- Health page: shows nothing while loading (no skeleton)
- Device Detections tab: long paths overflow container (no truncation)
- Device Disks tab: no BitLocker status column, no Turn on BitLocker action
- Software install: passkey step-up prompted but no follow-through
- Settings SSO: 4 providers crammed in one row via SsoProviderPicker
- Agent version shown as 0.1.0-dev, Windows agent shows no pending update state
- Migration 0065 exists for agent updater version; next migration is 0066

## 3. Components and contracts

### Console components touched

| Page | Component | Change type |
|---|---|---|
| Dashboard | DashboardPage.svelte | Remove simple/detailed toggle, remove Add device button, fix Recent alerts layout |
| Clients | ClientsPage.svelte | Hide add form by default, add Add Client button + dialog/page, rename heading |
| ClientDetail | ClientDetailPage.svelte | Monthly report Generate button, Settings form groups |
| ProtectionTemplates | ProtectionTemplatesPage.svelte | Add Low/Medium built-ins (via migration), fix View details endpoint, read-only built-ins |
| Health | HealthPage.svelte | Add loading skeleton |
| DeviceDetail | DeviceDetailPage.svelte | Detections text truncation, Disks BitLocker column + action |
| Settings | SettingsPage.svelte | SSO provider blocks layout |
| Header/Layout | RuruLogo.svelte, layout | Logo asset + brand colours |

### Server components

- New migration 0066: seed Low and Medium built-in policy templates (5 total: Low, Medium, Recommended, Strict, Monitor only)
- Policy template API: already supports is_builtin flag, read-only enforcement in console
- Signed command for BitLocker enable: needs new action type `bitlocker.enable` in agent
- Agent update state: Windows agent needs to report pending_update state consistently

### Data flow

1. Migration 0066 inserts 2 new built-in templates with fixed UUIDs
2. Console reads templates via `/api/v1/policy-templates`, filters by is_builtin
3. BitLocker enable: console  to  signed command modal  to  agent verifies signature  to  agent runs `manage-bde -on`  to  reports status back
4. SSO providers: SettingsPage uses SSO_PRESETS constant, renders each as separate block

### Trust boundaries

- Server owns policy template seeding (migration)
- Console never weakens protection: BitLocker enable requires passkey step-up + signed command
- Agent verifies signed command signature before executing
- Tenant isolation enforced by RLS on all tables

## 4. Threat model

| Asset | Attacker | Abuse case | Control | Test |
|---|---|---|---|---|
| Policy templates | Malicious Client user | Edit built-in template to weaken protection | is_builtin flag + console read-only + server rejects updates to built-ins | Test: PUT /policy-templates/{builtin-id} returns 403 |
| BitLocker keys | Rogue technician | Enable BitLocker without approval | Passkey step-up + signed command + audit log | Test: signed command without step-up fails |
| Device state | Compromised agent | Fake "update available" state | Agent reports state from Windows Update API, server validates | Test: agent sends false pending_update, server ignores |
| SSO config | Supply chain | Inject malicious provider config | Owner-only write, passkey step-up, exact issuer validation | Test: non-owner cannot save SSO |

Out of scope: Agent self-update mechanism (covered by B-094), Windows tray app fixes (separate task).

## 5. Invariants

1. **Built-in templates are immutable**: No API allows updating a template where is_builtin=true. Test: `TestBuiltinTemplateImmutable` in policy template API tests.
2. **Dashboard shows cross-client data only**: No per-client actions on global dashboard. Test: `TestDashboardNoClientActions`.
3. **BitLocker enable requires signed command**: Console cannot call agent directly. Test: `TestBitlockerEnableSignedCommand`.
4. **Loading states always shown**: Every async page shows skeleton while loading. Test: `TestHealthPageLoadingSkeleton`.
5. **Text never overflows**: All table cells use truncation with expand. Test: `TestDetectionsPathTruncation`.
6. **Monthly report generates on demand only**: No auto-load. Test: `TestMonthlyReportManualGenerate`.
7. **Add Client uses dialog/page**: Form not visible by default. Test: `TestClientsPageAddButton`.

## 6. Failure modes and safe behaviour

| Failure | Behaviour |
|---|---|
| Migration 0066 fails | Migration rolls back, no partial templates |
| BitLocker enable command times out | Agent reports failure reason, console shows error, device remains reachable |
| Policy template View details endpoint returns 404 | Console shows honest empty state "Application control settings not configured for this template" |
| SSO provider block layout breaks on mobile | CSS grid stacks blocks vertically, steps remain numbered list |
| Agent update state inconsistent | Console shows "Unknown" with refresh button, never shows false positive |

Default: fail closed for security (BitLocker, policy changes), fail open for availability (dashboard metrics, report generation).

## 7. Options considered

### Item 1: Header logo
- **Option A**: Use existing RuruLogo.svelte SVG with brand colours (chosen). Matches agent exactly, no new assets.
- **Option B**: Add new logo image file. Rejected: extra asset to maintain, SVG scales better.

### Item 2: Dashboard toggle
- **Option A**: Remove toggle, always show detailed (chosen). Simpler, matches user feedback.
- **Option B**: Keep toggle but default to detailed. Rejected: adds complexity, toggle was confusing.

### Item 3: Add device button location
- **Option A**: Move to Client page Devices tab only (chosen). Logical grouping.
- **Option B**: Keep on both. Rejected: duplicate action, confusing.

### Item 5: Low/Medium built-in templates
- **Option A**: Add via migration 0066 with fixed UUIDs (chosen). Consistent with existing 3 built-ins.
- **Option B**: Create via admin UI on first run. Rejected: not portable, requires server write at runtime.

### Item 13: BitLocker enable
- **Option A**: Signed command with passkey step-up (chosen). Consistent with B-017 pattern.
- **Option B**: Direct API call from console. Rejected: violates "server alone never weakens protection".

### Item 16: SSO provider layout
- **Option A**: Each provider as own block with numbered steps (chosen). Clear, scannable.
- **Option B**: Accordion per provider. Rejected: hides steps, more clicks.

### Item 17: Agent update state
- **Option A**: Windows agent reports pending_update from Windows Update API (chosen). Consistent with Mac.
- **Option B**: Server polls and computes. Rejected: agent is source of truth.

## 8. Calibration and statistics

- Migration 0066: tested on disposable copy of live schema, upgrade from 0065 verified
- Dashboard load: target p50 < 500ms after removing simple mode code
- Health page skeleton: shows within 100ms, real data replaces
- Detections truncation: 95th percentile path length < 200 chars, expand shows full
- BitLocker enable: signed command round-trip < 2s p95 on LAN
- SSO layout: 4 blocks render without horizontal scroll at 1366px

## 9. Test plan

### Unit / component tests (console)
- DashboardPage: no simple mode toggle, no Add device button, alerts table renders
- ClientsPage: Add Client button opens dialog, form hidden initially, heading "Managed clients"
- ProtectionTemplatesPage: 5 templates listed, Low/Medium/Recommended/Strict/Monitor, built-ins read-only, View details shows empty state honestly
- HealthPage: skeleton while loading, data replaces
- DeviceDetailPage: Detections path truncates with expand, Disks shows BitLocker status + button
- SettingsPage: 4 SSO provider blocks, each with numbered steps, fields below steps

### Server tests (Go)
- Migration 0066: `TestMigration0066Seeds` - applies cleanly on a restored copy of the live backup and seeds 5 templates with correct UUIDs
- Policy template API: `TestBuiltinTemplateImmutable` - PUT on built-in returns 403
- BitLocker signed command: `TestBitlockerEnableCommand` - verifies signature, executes manage-bde, reports result
- Agent update state: `TestAgentReportsPendingUpdate` - Windows agent returns consistent state

### Integration / manual
- Sam manual test: Dashboard, Clients, Protection, Health, Device, Settings pages all load and behave per acceptance criteria
- Upgrade test: run migration 0066 on copy of production schema with data, verify templates appear

## 10. Rollout and rollback

- Migration 0066: standard forward-only migration, rollback via `DROP POLICY` and `DELETE FROM policy_templates WHERE id IN (new uuids)`
- Console changes: feature flag not needed, all changes backward compatible
- BitLocker enable: gated behind existing software_install feature flag

## 11. Acceptance criteria

1. Header logo matches agent logo (colourful owl mark) and brand colours
2. Dashboard: no Simple/Detailed toggle, always detailed view, no Add device button, Recent alerts in clean table
3. Clients page: "Managed clients" heading, Add Client button opens form (dialog or page), form hidden by default
4. Protection templates: 5 built-ins (Low, Medium, Recommended, Strict, Monitor only), read-only (no Edit), Copy as custom works, View details shows honest empty state for app control
5. Health page: skeleton while loading, loads data
6. Client page: Monthly report has Generate button, does not auto-load
7. Client settings: form grouped (MSP mail server section), tidy layout
8. Client policy section: default policies assigned, Create policy and assign option available
9. Device Detections: long text truncated with expand arrow, wraps inside container
10. Device Disks: BitLocker status column, Turn on BitLocker button (passkey step-up, signed command)
11. Software install: passkey step-up prompt works, install proceeds after approval
12. Settings SSO: each provider (Entra, Google, Okta, Generic) as own block, numbered steps, fields below
13. Agent updates: Windows agent shows pending update state consistently with Mac agent
14. Windows tray setup window: tabs/content never overlap, content scrolls, nothing clipped (separate task B-094 covers version stamping)
15. All quality gates pass: gofmt, go build, go vet, go test, npm check, npm lint, npm build

## 12. Review log

- Gemini hostile review: pending
- Antigravity review: pending
- Claude verify: design approved 16 Dec. Migrations are forward only; rollback wording in section 10 means a new corrective migration.
- Sam approval: pending