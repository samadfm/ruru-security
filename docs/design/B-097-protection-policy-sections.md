<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-097 Protection policy sections: multiple antivirus and firewall policies per Client

Status: DRAFT. Author: Ruru engineering. Inputs: B-055 policy templates, B-017 signed commands, B-053 health exemptions, B-056 client sites, ADR-041 device side controls, docs/design/UX-STANDARD.md.

## 1. Problem and goal

Today a Client has exactly one policy template assignment (`tenant_policy_assignment`). The template contains all sections (Defender, Firewall, ASR, Exclusions, Agent, USB, AppControl, Vault). Sam wants the Protection area of a Client to hold more than one antivirus policy and more than one firewall policy, scoped to device groups, so an MSP can assign a strict antivirus policy to servers and a balanced one to laptops, while keeping a single Client record.

This is a design document only. Code tasks follow after Sam approves.

## 2. Current model (quote file names)

**Database:** `server/migrations/0022_b055_policy_templates.sql` lines 56-62 (`tenant_policy_assignment` single template per tenant), lines 70-85 (`device_policy_override` single device override).  
**Server API:** `internal/server/api/policy_templates.go` lines 451-478 (`handleGetClientPolicyAssignment`), lines 491-599 (`handleSetClientPolicyAssignment`), lines 601-765 (device override handlers).  
**Agent delivery:** `internal/server/api/policy_templates.go` lines 827-944 (`createPolicyApplyCommandsForClient`, `createPolicyApplyCommandForDevice`) builds one signed `policy.apply` envelope per Client or device containing the full template JSON.  
**Console:** `console/src/pages/ClientDetailPage.svelte` lines 91-105 (policy tab state), lines 287-329 (load templates and assignment), lines 309-329 (`assignPolicyTemplate`). `console/src/pages/ProtectionTemplatesPage.svelte` lines 115-123 (template tabs: defender, firewall, asr, exclusions, agent, vault, app-control).

## 3. Proposed data model

### 3.1 New tables (all FORCE ROW LEVEL SECURITY, tenant_id, ruru_tenant_isolation policy, grants to ruru_app)

```sql
-- Policy section type enum: 'defender', 'firewall', 'asr', 'usb', 'exclusions', 'agent', 'app_control', 'vault'
CREATE TYPE policy_section_type AS ENUM ('defender','firewall','asr','usb','exclusions','agent','app_control','vault');

-- Policy section assignment: one row per section per Client, optional device_group_id for scoping
CREATE TABLE client_policy_section_assignment (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  section_type      policy_section_type NOT NULL,
  template_id       uuid NOT NULL REFERENCES policy_templates(id) ON DELETE RESTRICT,
  template_version  bigint NOT NULL DEFAULT 1 CHECK (template_version >= 1),
  device_group_id   uuid REFERENCES device_groups(id) ON DELETE SET NULL,  -- nullable: applies to all devices in Client not covered by a more specific group
  priority          int NOT NULL DEFAULT 0,  -- higher wins for conflict resolution
  assigned_by       uuid REFERENCES admins(id) ON DELETE SET NULL,
  assigned_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, section_type, device_group_id, template_id)
);

-- Device groups for policy scoping (reuses B-056 pattern, new table)
CREATE TABLE device_groups (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX device_groups_tenant_lower_name ON device_groups (tenant_id, lower(btrim(name)));

-- Device group membership
CREATE TABLE device_group_members (
  device_group_id uuid NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
  device_id       uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  PRIMARY KEY (device_group_id, device_id)
);
```

RLS on all new tables: `tenant_id = ANY (ruru_tenants())` USING and WITH CHECK. Grants: SELECT, INSERT, UPDATE, DELETE TO ruru_app.

### 3.2 Backwards compatible default

The existing `tenant_policy_assignment` row is the **baseline**. If a Client has no `client_policy_section_assignment` rows, the baseline template applies to all sections for all devices. The migration seeds no new rows; the first explicit section assignment overrides only that section for the scoped group.

### 3.3 Device override per section

A device can have a per-section override (`device_policy_section_override`) following the same pattern as `device_policy_override` but per section. Kept for v2 to limit scope.

## 4. Precedence and conflict rules

**Rule: most restrictive wins per setting, with explicit priority as tiebreaker.**

Rationale: security posture must never be weakened by accident. If two policies touch the same setting (e.g., two defender policies both set `cloud_block_level`), the stricter value is applied. Strictness is defined per setting in code (`internal/agent/settings/floor.go` weakening floor). Example: `cloud_block_level` order: `zero_tolerance > high_plus > high > default`; `controlled_folder_access`: `block > audit > off`; firewall profiles: `enabled > disabled`; ASR rules: `block > audit > off`; exclusions: fewer paths is stricter.

If strictness is equal (same value), the higher `priority` column wins. If still equal, the newer `assigned_at` wins (deterministic).

This rule is enforced in the server when building the merged policy document for signing. The agent never resolves conflicts; it receives one resolved, signed document.

## 5. Agent delivery and verification

### 5.1 Merged policy document

The server computes the effective policy per device at assignment time (or when a device checks in) by:
1. Starting with the baseline template (`tenant_policy_assignment`)
2. For each section type, finding the most specific `client_policy_section_assignment` that matches the device (device group membership or null = all devices)
3. Applying most-restrictive-wins per setting across matching assignments
4. Applying device override if present
5. Producing one `DesiredPolicyV2` JSON per device

### 5.2 Signed envelope

The merged document is wrapped in a `policy.apply` signed command envelope (B-017):
- `policy_version`: monotonic per Client, increments on any section change
- `targets`: explicit device UUID list (no wildcards)
- `params.policy`: the merged `DesiredPolicyV2` JSON
- `bundle_sha256`: SHA-256 of the canonical policy JSON (RFC 8785 JCS)
- Signatures: per B-017 R2.2 (WebAuthn assertions), R2.3 (dual signature for weakening)

### 5.3 Agent verification

Agent verifies per B-017 section 4.2: signature chain, time window, replay store, `policy_version` monotonicity, `bundle_sha256` matches downloaded policy, device ID in targets. Agent stores the resolved document and applies it via `Engine.ReconcileV2`. Drift repair re-applies the same signed document.

## 6. Migration plan (backwards compatible)

1. **Migration 0068** (next after 0067): create `device_groups`, `device_group_members`, `client_policy_section_assignment` tables with RLS and grants. No data migration.
2. **Application code**: when reading effective policy for a device, if `client_policy_section_assignment` has rows for the tenant, use the new merge logic; else fall back to `tenant_policy_assignment` (current behaviour). No breaking change for existing Clients.
3. **Test on restored DB copy**: run migration on a copy of production schema with data, verify:
   - Existing Clients with `tenant_policy_assignment` still get their template applied to all devices
   - New section assignments override only their section for the scoped group
   - `policy_version` increments correctly
   - Signed envelope passes agent verification
4. **Rollback**: standard forward-only migration; rollback via new corrective migration dropping the three tables.

## 7. API changes

### New endpoints (all session auth, MSP scope, CSRF protected for writes, role Owner for creates/updates, passkey step-up for weakening, audit entry):

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/clients/{clientId}/policy-sections` | List section assignments for a Client |
| PUT | `/api/v1/clients/{clientId}/policy-sections/{sectionType}` | Assign template to section (body: template_id, template_version, device_group_id?, priority?) |
| DELETE | `/api/v1/clients/{clientId}/policy-sections/{sectionType}/{assignmentId}` | Remove section assignment |
| GET | `/api/v1/clients/{clientId}/device-groups` | List device groups |
| POST | `/api/v1/clients/{clientId}/device-groups` | Create device group |
| PUT | `/api/v1/clients/{clientId}/device-groups/{groupId}` | Update device group |
| DELETE | `/api/v1/clients/{clientId}/device-groups/{groupId}` | Delete device group |
| POST | `/api/v1/clients/{clientId}/device-groups/{groupId}/members` | Add device to group |
| DELETE | `/api/v1/clients/{clientId}/device-groups/{groupId}/members/{deviceId}` | Remove device from group |

### Changed endpoints:
- `GET /api/v1/clients/{clientId}/policy-assignment`: returns baseline assignment plus a summary of section overrides (read only for now).
- `PUT /api/v1/clients/{clientId}/policy-assignment`: updates baseline only; does not affect section assignments.

### Policy apply command creation:
- `createPolicyApplyCommandsForClient` merges per device and creates one envelope per device (or batch by group). `policy_version` is the max of baseline version and all section assignment versions.

## 8. Console UI states

### 8.1 Client Detail page — Policies tab
- Shows baseline assignment card (current UI)
- New "Section overrides" accordion: one row per section type with:
  - Section label (Threat prevention, Firewall, etc.)
  - Current effective template for the default group (all devices)
  - "Add override" button → modal to pick template, version, device group, priority
  - If overrides exist: list them with group name, template, version, priority, "Edit", "Remove"

### 8.2 Device Groups page (new, under Client Settings)
- Table of groups: name, description, device count, sections using this group
- Create/edit group modal (name, description)
- Group detail drawer: member devices (searchable), section assignments using this group

### 8.3 Protection Templates page
- No change to template editor (sections remain tabs)
- Template list shows which Clients/groups use it per section

### 8.4 UX-STANDARD compliance
- Every setting has label, help line, InfoTip tooltip, safe default
- Plain English, sentence case, no dashes
- Light/dark, AA contrast, keyboard usable
- Loading skeletons, empty states with one action button
- Passkey step-up modal for any change that weakens protection

## 9. Threat model table

| Asset | Attacker | Abuse case | Control | Test |
|---|---|---|---|---|
| Section assignment | Malicious MSP admin | Assign weak firewall policy to server group | Passkey step-up + dual signature (weakening) + most-restrictive merge | `TestSectionAssignmentWeakeningRequiresDualSig` |
| Device group membership | Compromised server | Move device to weak group | RLS on device_group_members; server cannot bypass tenant scope | `TestDeviceGroupRLSIsolation` |
| Merged policy document | Server RCE | Inject weakened setting into merged doc | Agent verifies `bundle_sha256` matches signed policy; weakening floor enforced on agent | `TestAgentRejectsWeakenedMergedPolicy` |
| Policy version rollback | Server RCE | Replay old lower policy_version | Agent refuses lower `policy_version` (B-017 R2.3) | `TestAgentRejectsLowerPolicyVersion` |
| Baseline fallback | Tenant admin error | Delete section assignment, expect baseline | Fallback to `tenant_policy_assignment` is deterministic, signed | `TestSectionDeleteFallsBackToBaseline` |

## 10. Invariants with named tests

1. **Most restrictive wins**: For any setting present in multiple section assignments, the effective value equals the most restrictive per the weakening floor. Test: `TestMostRestrictiveWinsMerge`.
2. **Priority tiebreaker**: When strictness equal, higher `priority` wins. Test: `TestPriorityTiebreaker`.
3. **Baseline fallback**: If no section assignment matches a device for a section, baseline template value is used. Test: `TestBaselineFallback`.
4. **Policy version monotonic**: Any section change increments `policy_version` for affected devices. Test: `TestPolicyVersionMonotonic`.
5. **RLS on all new tables**: Every new table has `tenant_id`, `FORCE ROW LEVEL SECURITY`, `ruru_tenant_isolation` policy, grants to `ruru_app`. Test: `TestSectionAssignmentRLS` (extends existing RLS test pattern).
6. **Agent receives one signed doc per device**: No partial or unsigned policies reach the agent. Test: `TestAgentReceivesSingleSignedPolicy`.
7. **Weakening requires dual signature**: Any merged policy that weakens vs active policy requires 2 WebAuthn signatures. Test: `TestWeakeningRequiresDualSignature`.
8. **Device group scoping works**: Assignment with `device_group_id` only affects members. Test: `TestDeviceGroupScoping`.

## 11. Options considered

### Conflict resolution: most restrictive wins vs explicit priority only
- **Option A: Most restrictive wins (chosen).** Safety by default; an admin cannot accidentally weaken protection by adding a second policy. Matches B-017 R2.3 weakening floor philosophy.
- **Option B: Explicit priority only.** Simpler but error prone; a low-priority strict policy could be overridden by a high-priority weak one. Rejected.

### Scope: device groups vs device tags
- **Option A: Device groups (chosen).** Explicit membership, auditable, matches `client_sites` pattern (B-056). Supports "Servers", "Laptops", "Kiosks" groups.
- **Option B: Device tags.** More flexible but harder to audit; tags are free text, no RLS boundary. Rejected.

### Merge time: at assignment vs at device check-in
- **Option A: At assignment (chosen).** Predictable, allows immediate signed command delivery, audit shows exact merged doc at assignment time.
- **Option B: At device check-in.** More dynamic but harder to audit; device might receive different policy than admin saw. Rejected.

## 12. Calibration and statistics

- New tables: 3 (device_groups, device_group_members, client_policy_section_assignment)
- Migration number: 0068 (0067 is built-in policy templates comment fix)
- API endpoints: 10 new, 2 changed
- Console pages: 1 new (Device Groups under Settings), 2 modified (ClientDetail Policies tab, ProtectionTemplates)
- Target: merge computation < 10ms per device; signed envelope creation < 50ms per device

## 13. Test plan

### Unit / component tests (console)
- ClientDetailPage Policies tab: section overrides accordion renders, add override modal works, group selector populated
- DeviceGroups page: CRUD group, add/remove members, shows sections using group
- ProtectionTemplatesPage: template list shows section usage per Client/group

### Server tests (Go)
- Migration 0068: `TestMigration0068Seeds` — applies cleanly on restored copy, tables have RLS and grants
- Merge logic: `TestMostRestrictiveWinsMerge`, `TestPriorityTiebreaker`, `TestBaselineFallback`, `TestDeviceGroupScoping`
- API: `TestSectionAssignmentRequiresOwner`, `TestSectionAssignmentStepUpForWeakening`, `TestSectionAssignmentAuditEntry`
- Policy apply: `TestPolicyApplyCommandPerDevice`, `TestPolicyVersionMonotonic`, `TestBundleHashMatchesPolicy`
- RLS: `TestSectionAssignmentRLS`, `TestDeviceGroupRLS`, `TestDeviceGroupMembersRLS`
- Adversarial: `TestAgentRejectsWeakenedMergedPolicy`, `TestAgentRejectsLowerPolicyVersion`

### Integration / manual
- Sam manual test: create device group, assign strict defender to Servers group, balanced to Laptops, verify agents receive correct merged policy
- Upgrade test: run migration 0068 on copy of production schema with data, verify existing Clients unchanged

## 14. Rollout and rollback

- Migration 0068: forward only. Rollback via corrective migration dropping the three tables.
- Console changes: feature flag `policy_sections` (off by default). Enable after migration verified.
- Baseline assignment unchanged; no migration of existing data needed.
- Agent changes: none (receives same `policy.apply` envelope format, just with merged policy).

## 15. Task breakdown (one queue task each)

| Task | Scope | Depends on |
|---|---|---|
| T-122-01 | Migration 0068: device_groups, device_group_members, client_policy_section_assignment with RLS | Design approved |
| T-122-02 | Store methods for device groups (CRUD, membership) | T-122-01 |
| T-122-03 | Store methods for section assignments (CRUD, merge logic) | T-122-01 |
| T-122-04 | API handlers for device groups (list, create, update, delete, members) | T-122-02 |
| T-122-05 | API handlers for section assignments (list, create, delete, merge preview) | T-122-03 |
| T-122-06 | Policy merge function: most restrictive wins, priority tiebreaker, baseline fallback | T-122-03 |
| T-122-07 | Policy apply command creation: per-device merged envelope, version increment | T-122-06 |
| T-122-08 | Adversarial tests for merge and weakening floor | T-122-06 |
| T-122-09 | Console Device Groups page (Settings tab) | T-122-04 |
| T-122-10 | Console ClientDetail Policies tab: section overrides accordion | T-122-05 |
| T-122-11 | Console ProtectionTemplatesPage: section usage per Client/group | T-122-05 |
| T-122-12 | Integration test: migration on restored DB, end-to-end assignment to agent | T-122-07 |
| T-122-13 | Documentation update: policy sections in admin guide | T-122-10 |

## 16. Review log

- Gemini hostile review: pending
- Antigravity review: pending
- Claude verify: design draft complete, ready for Sam review
- Sam approval: pending

(End of document - under 300 lines)