# B-051 Plain English Security Posture and Compliance Monitor

Status: revision 2, 2026-12-06, after Gemini hostile review (Revision 2 at the end overrides earlier sections). Builders: Codex for phases 1 to 3 with Claude review, Antigravity for phase 4 onward.
Inputs: owner brief 2026-12-06, posture/FORMAT.md, posture/checks/*.yaml, ADR-041, ADR-042 (editions), ADR-044, B-017, B-043, B-046, B-047, B-050.

## 0. Corrections to the brief (read first)

1. Ruru already has a deterministic posture engine on the agent: 16 YAML checks (RURU-POS-0001 to 0010 Windows, 1001 to 1006 Linux) with probes, expect operators, fixtures, fix steps, a 0 to 100 device score, and GET /api/v1/posture/catalogue. B-051 does not add a second engine. It adds a server side layer on top: plain English wording, fleet rules computed from results the server already stores, framework mappings, history and reports. The agent stays unchanged.
2. Telemetry that exists today: Defender real time, signature age and Tamper Protection; firewall profiles; BitLocker system drive; UAC; signed in user is not admin; Windows update age; SMB1 off; RDP off or NLA; Linux updates, auto updates, firewall, SSH root and password login, reboot pending; device last check in, agent version, detections history.
   Telemetry that does not exist yet and therefore gets no Day 1 rule: ASR rules, local administrator count, DNS and NRPT filter status (B-043), Microsoft 365 signals such as MFA (B-050), backups, application control, macro settings. Rules for these are written with status planned and are never shown or scored until the telemetry ships with its own probe and fixtures.
3. Signed remediation actions do not exist yet (B-017). The catalogue can reference a remediation id, but the console shows Fix automatically only when that action exists and is signed; until then it shows the manual steps.
4. Licences (checked 2026-12-06):
   a. CIS Controls are CC BY-NC-ND 4.0; commercial use needs a CIS SecureSuite membership, with a cheaper Supporter licence for companies under USD 200,000 annual revenue. No CIS mapping ships in any edition before that licence is signed. Source: cisecurity.org/cis-controls-supporters.
   b. Essential Eight publications are CC BY 4.0 (attribution). Mapping can ship, including in Community.
   c. SMB1001 is owned by Dynamic Standards International; we may reference tier names and control numbers only, never copy control text, and we ask DSI before marketing any SMB1001 feature. Bronze to Gold are self attested by a director, so Ruru produces evidence to help that attestation; it never says certified or compliant.
   d. Cyber insurance has no single standard. Ruru shows Questions insurers often ask, never Insurance ready or approved.
5. Every claim follows the release only rule: a result is shown only if it comes from a check that exists in the catalogue of the running server and was actually evaluated on the device. Not measured is shown as Not measured, never as a pass or a fail.

## 1. Catalogue layout

Two layers, both embedded in the server binary and validated at start up (the server refuses to start on an invalid file, like the posture loader today).

1. Device checks: the existing posture/checks/*.yaml, with 2 new optional fields (FORMAT.md v0.3):
   - plain_title (max 60): owner friendly title, for example Virus protection is switched on.
   - business_risk (max 2 sentences, max 280 characters): what goes wrong for the business, no jargon.
   Existing title, reason and fix stay.
2. Health rules: posture/rules/*.yaml (new). A rule is a business level statement computed on the server from device check results and server signals. Rules never contain code, regular expressions or free form expressions; only the fixed evaluation kinds below.
3. Framework mappings: posture/frameworks/<framework>.yaml (Essential Eight in Community; others in the private Pro repo). Mappings point from a framework control to rule ids, so the rule files stay free of licensed text.

## 2. Health rule schema (posture/rules/*.yaml)

```yaml
# SPDX-License-Identifier: Apache-2.0
id: RURU-HR-0001            # never reused
version: 1
status: active              # active | planned (planned is never served or scored)
severity: high              # low | medium | high | critical
category: viruses           # viruses | updates | data | accounts | network | visibility
plain_title: Virus protection is on for every computer
business_risk: >
  A computer without working virus protection can be infected by one bad
  download. Ransomware usually starts on a single unprotected machine.
evaluate:
  kind: fleet_percent_pass  # see the kinds table
  checks: [RURU-POS-0001]
  pass_at: 100              # percent of measured devices that pass
  warn_at: 90
requires_telemetry: [check:RURU-POS-0001]
scope_platforms: [windows10, windows11]
remediation:
  manual_from_check: RURU-POS-0001   # show that check's fix.manual steps
  action_id: posture.fix.defender_realtime   # only offered when the signed action exists (B-017)
insurer_question: Is antivirus or endpoint protection installed and running on all computers?
```

Evaluation kinds (closed list, adding one needs an ADR):

| kind | inputs | result |
|---|---|---|
| device_check | checks: [1 id] | per device pass, fail, unknown, not measured |
| fleet_percent_pass | checks, pass_at, warn_at | pass when the share of measured devices that pass is at least pass_at; warn between warn_at and pass_at |
| fleet_all_pass_any_of | checks (list) | per device pass if any listed check passes (used to join Windows and Linux variants), then 100 percent rule |
| fleet_max_age_days | signal: last_seen or agent_version_age, max_days | pass when no measured device is older than max_days |
| fleet_count_zero | signal: open_detections | pass when the count is 0 |

Loader rules: every id in checks must exist in the embedded posture catalogue; every requires_telemetry entry must be in the server capability list (embedded check ids plus the server signals last_seen, agent_version, open_detections); a rule failing either rule is rejected at start up unless status is planned. A Go test fails if user facing fields contain jargon from a deny list (CVE, WMI, NRPT, ASR, GPO, SMB, NLA, UAC, registry, PowerShell, DKIM, DMARC) unless the word is explained in the same sentence.

## 3. Day 1 rules (all backed by existing telemetry)

| id | plain title | kind | backed by | E8 ML1 | CIS IG1 (licence gated) | SMB1001 (tier, verify ids with DSI) | insurer question |
|---|---|---|---|---|---|---|---|
| HR-0001 | Virus protection is on for every computer | fleet_percent_pass 100 | POS-0001 | none (not an E8 strategy) | 10.1 | Bronze, antivirus | antivirus on all computers |
| HR-0002 | Virus definitions are up to date | fleet_percent_pass 100 | POS-0002 | none | 10.2 | Bronze, antivirus | same |
| HR-0003 | Nobody can switch virus protection off | fleet_percent_pass 100 | POS-0003 | none | none | none | none |
| HR-0004 | A firewall is on for every computer | fleet_all_pass_any_of | POS-0004, POS-1003 | none | 4.5 | Bronze, firewall | firewall in place |
| HR-0005 | Laptop and PC drives are encrypted | fleet_percent_pass 100 | POS-0005 | none | 3.6 | Silver or Gold (verify) | data encrypted at rest |
| HR-0006 | Everyday accounts do not have admin rights | fleet_percent_pass 100 | POS-0007 | Restrict administrative privileges (partial) | 5.4 | Silver (verify) | admin rights restricted |
| HR-0007 | Security updates are installed | fleet_all_pass_any_of | POS-0008, POS-1001 | Patch operating systems (partial: age only) | 7.3 | Bronze, software updates | patches applied within 30 days |
| HR-0008 | Old risky file sharing is switched off | fleet_percent_pass 100 | POS-0009 | User application hardening (no: OS hardening, not mapped) | 4.8 (verify) | none | none |
| HR-0009 | Remote access to computers is protected | fleet_all_pass_any_of | POS-0010, POS-1005 | none | 4.1 (verify) | Silver (verify) | remote access secured |
| HR-0010 | Every computer is checking in | fleet_max_age_days 7 on last_seen | server signal | none | 1.1 (partial) | none | inventory of devices |

Planned (status planned, hidden until telemetry ships): MFA on email (B-050), backups exist and were tested (needs a backup connector or an owner attestation), ASR rules on (new Windows probe), local admin count (new probe), web filter active (B-043), application control and Office macros (E8, new probes).

Partial mappings are labelled Partial in the UI with one sentence on what is not covered (for example: Ruru checks that updates were installed in the last 35 days; Essential Eight also requires patching within 2 weeks for some updates).

## 4. Scores

1. Device score: unchanged (agent side, deterministic deductions).
2. Tenant hygiene score 0 to 100: weighted share of active Day 1 rules that pass (severity weights critical 4, high 3, medium 2, low 1); warn counts half. Rules with no measured device are excluded and listed as Not measured. The formula is shown in the UI, like the device score today.
3. Framework view (Pro): per control Met, Partial, Not met, Not measured, or Needs your answer (controls Ruru cannot see, answered by a named person with a date and stored as self declared).

## 5. PostgreSQL (next free migration numbers at build time; B-043 has reserved 0011 and 0012)

Core:

```sql
-- posture_snapshots: one row per device when its results change, plus one heartbeat row per day
CREATE TABLE posture_snapshots (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL,
  device_id     uuid NOT NULL,
  evaluated_at  timestamptz NOT NULL,
  catalogue_ver text NOT NULL,            -- hash of the embedded catalogue
  score         smallint CHECK (score BETWEEN 0 AND 100),  -- NULL when not measured
  results       jsonb NOT NULL,           -- [{"id":"RURU-POS-0001","state":"pass","deduction":0}]
  results_hash  bytea NOT NULL,           -- sha256 of canonical results, for change detection
  FOREIGN KEY (device_id, tenant_id) REFERENCES devices (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX posture_snapshots_device_time ON posture_snapshots (tenant_id, device_id, evaluated_at DESC);
ALTER TABLE posture_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE posture_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON posture_snapshots
  USING (tenant_id = ANY (ruru_current_tenant_ids()))
  WITH CHECK (tenant_id = ANY (ruru_current_tenant_ids()));
GRANT SELECT, INSERT, DELETE ON posture_snapshots TO ruru_app;
```
Use the exact policy expression and helper names from migration 0010; the names above are placeholders for the pattern. Insert only when results_hash differs from the latest row or the latest row is older than 24 hours, inside the existing report transaction with a savepoint (as recordDetections does). Retention: Community 30 days, Pro 400 days, pruned in the same transaction.

Pro (private repo migrations, own numbering, same RLS pattern):

```sql
CREATE TABLE compliance_daily (
  tenant_id     uuid NOT NULL,
  day           date NOT NULL,
  framework     text NOT NULL CHECK (framework IN ('e8_ml1','smb1001','cis_ig1','insurer')),
  framework_ver text NOT NULL,
  hygiene_score smallint NOT NULL,
  met int NOT NULL, partial int NOT NULL, not_met int NOT NULL, not_measured int NOT NULL, needs_answer int NOT NULL,
  detail        jsonb NOT NULL,          -- per control state and the rule ids behind it
  PRIMARY KEY (tenant_id, framework, day)
);
CREATE TABLE compliance_attestations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL, framework text NOT NULL, control_ref text NOT NULL,
  answer text NOT NULL CHECK (answer IN ('yes','no','not_applicable')),
  note text CHECK (length(note) <= 500),
  answered_by uuid NOT NULL, answered_at timestamptz NOT NULL, expires_at timestamptz NOT NULL
);
CREATE TABLE evidence_exports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL, framework text NOT NULL,
  period_from date NOT NULL, period_to date NOT NULL,
  created_by uuid NOT NULL, created_at timestamptz NOT NULL,
  sha256 bytea NOT NULL                   -- the PDF itself is not stored; it is regenerated from compliance_daily
);
-- FORCE RLS and ruru_tenant_isolation on all 3; writes audited through withAudit.
```

## 6. Open core boundary

Core (AGPL, this repo): rule loader and evaluator, Day 1 rules, tenant hygiene score, Essential Eight ML1 mapping (CC BY 4.0, with attribution), plain English Health page, posture_snapshots with 30 day history.
Pro (private repo): SMB1001, CIS IG1 (only after the CIS licence), insurer question set, attestations, 400 day drift charts, Executive and Insurance Evidence PDF, scheduled monthly email of the PDF.
Hook: core defines in internal/server/compliance an interface ComplianceProvider { Frameworks() []FrameworkInfo; Evaluate(ctx, tenantID) ...; } and a registry filled at build time; Community registers only the E8 provider. The console asks GET /api/v1/compliance/frameworks and shows Pro tabs only when the server lists them, so the open source UI has no dead buttons.

## 7. API

1. GET /api/v1/health (tenant scope, any signed in role): hygiene score, formula inputs, rule results with plain fields, coverage counts (devices measured and not measured, rules active and planned).
2. GET /api/v1/clients/{id}/health, GET /api/v1/devices/{id}/health.
3. GET /api/v1/health/history?days=30 (core, from posture_snapshots).
4. Pro: GET /api/v1/compliance/{framework}, PUT /api/v1/compliance/{framework}/attestations/{control} (audited, step up not required, self declared label), POST /api/v1/compliance/{framework}/export (returns PDF, audited, rate limited 10 per hour per tenant).

## 8. Console (Svelte 5)

Route Health (sidebar, above Devices), also a Health tab on Client and Device pages.

1. Header card: hygiene score ring, one sentence (Your business is in good shape, 2 things need attention), last checked time, How is this worked out link (shows the formula).
2. Fix these first: up to 3 cards, highest severity times affected devices. Each card: plain title, business risk, affected devices (count, list on expand), Show me how (manual steps from the check), Fix automatically only when a signed action exists.
3. Categories as collapsible sections with icons: Viruses, Updates, Your data, Accounts, Network, Visibility. Each rule row: status pill (Good, Needs attention, Not measured), plain title, devices affected.
4. Coverage strip: We checked 10 things across 9 computers. 2 computers are not measured yet (Linux checks for these items are coming). Planned items listed as Coming soon, never as fails.
5. Pro tabs (only when listed by the server): Insurance questions (Yes, No, Ruru cannot see this: needs your answer), Essential Eight, SMB1001, CIS IG1, Trend (line chart of the hygiene score and controls met), Download evidence PDF with a confirm dialog that says what the PDF is and is not.
6. Words: no jargon in titles and risk text; every framework screen carries the line This shows how your settings line up with the framework. It is not a certification. PDF footer says the same, plus Generated by Ruru from device data on date, with the evidence hash.
7. Components: HealthScoreCard, FixFirstList, RuleRow, CoverageStrip, FrameworkTable, AttestationDialog, TrendChart (reuse the existing chart library already in console/package.json; no new dependency without THIRD_PARTY review).

## 9. Build phases for Antigravity (one commit per item, CI green, Claude review)

Phase 0, Claude and Sam (before code): Gemini hostile review of this spec; apply for the CIS Controls Supporter licence (Sam); email DSI about SMB1001 references (Sam); add Essential Eight attribution to THIRD_PARTY.md.
Phase 1, Core catalogue (about 1 day): FORMAT.md v0.3 with plain_title and business_risk on all 16 checks; posture/rules schema, loader, validator, capability list, jargon deny list test; the 10 Day 1 rules; Go tests including a rule that references a missing check must fail start up.
Phase 2, Core evaluator and API (about 1 day): internal/server/health evaluator (pure functions over stored device results and signals, table tests), the GET endpoints, contract test that the console types match the API.
Phase 3, Core UI (about 2 days): Health page, tabs, Fix first list, coverage strip; svelte-check, build, accessibility pass, screenshot review by Claude.
Phase 4, Core history (about 1 day): posture_snapshots migration tested on a disposable database, insert on change in the report transaction, 30 day prune, trend line in Core.
Phase 5, Pro hook (about 1 day): ComplianceProvider interface and registry in core, E8 provider in core, /api/v1/compliance/frameworks.
Phase 6, Pro repo (after open source launch): compliance_daily job, attestations, insurer questions, SMB1001 and CIS mappings (after licences), drift charts, PDF export (pure Go PDF library after vetting), monthly email.
Phase 7, as telemetry ships: planned rules move to active only with their new probe, fixtures and Claude review (ASR, local admin count, web filter, MFA, backups).

## 10. Open questions for review
1. Should Fix first weigh by severity times devices, or by insurer impact first?
2. Is 7 days the right not checking in threshold for laptops that travel?
3. Where to draw Partial versus Met for Essential Eight patching, given Ruru measures update age only.
4. Can the Executive PDF be signed (Ed25519 with the installation key) so an insurer can verify it was not edited?

## Revision 2 after Gemini hostile review (2026-12-06, all 5 guardrails accepted)

R2.1 Freshness, no green by silence: every device result has an age. Older than the TTL (24 hours for desktops and servers, 72 hours for laptops, configurable per Client) it becomes stale, shown as Not checked recently, and counts as failing for every rule it affects. Not measured (no check exists for that OS) stays excluded; stale (check exists but data is old) never is. A tenant with 1 fresh device and 49 stale ones scores low, not 100.
R2.2 Weakest link rollup: a framework control is Passing only when every mapped rule passes on every in scope device; any failing rule makes it Failing; any stale or not measured rule makes it Partial at best. Controls only partly covered by technical checks always carry the label Technical checks only, part of this control is outside what Ruru can see. Status enum for every framework: not_measured, failing, partial, passing (compatible with ASD Essentials, launched 15 October 2026; Essential Eight ML1 stays the Community default because ASD keeps both during the transition and the ACS notes Essentials is not aimed at small businesses).
R2.3 Jargon isolation: owner_summary and business_risk are static strings from the YAML catalogue only, never interpolated with agent output. Raw agent strings (reason, error text) live only in technical_evidence, shown in a collapsed Technical details drawer and escaped as text.
R2.4 Flap debounce: a transition row in posture_snapshots is written only when the new results persist for 2 consecutive reports or 15 minutes, whichever is later; the device row keeps updating last seen as today. Daily heartbeat row unchanged.
R2.5 Signed evidence PDF (Pro): Ed25519 signature by the installation key over the exact PDF bytes, with Report ID, period, generation time, SHA-256 and signature printed in the footer, plus a ruru verify-report command and an offline verification page. The signed statement is: this report was generated by this Ruru installation from telemetry recorded between date A and date B and has not been altered. Never a compliance or certification claim.
R2.6 Pro entitlement is enforced in server middleware and in the provider registry (Pro providers register only in the Pro build), never by hiding UI tabs.
