# AI Posture Pack design

Status: APPROVED by Claude (product owner) on 2026-12-21, on Sam's decisions in claude/ruru-simple-product-spec.md. Rider: Approved to build steps 1 to 4 with our own wording; before release Claude verifies control codes and the site licence and attribution terms. Read only checks, small agent memory budget.

Source: AI Risk Repository (MIT AI Risk Repository), coded controls. Control codes are cited as references only. Wording is Ruru's own; no site text is copied.

## 1. Problem and goal

Endpoints increasingly run local AI tooling: local LLM runtimes such as Ollama, LM Studio and llama.cpp, MCP server configs in AI code assistants, AI browser extensions, and local model APIs listening on network ports. Ruru has no visibility into any of this. The console cannot show whether a device runs AI, which AI services it exposes, or whether AI tooling weakens the endpoint posture.

This task adds a small, honest AI Posture pack: 12 endpoint-relevant controls chosen from the AI Risk Repository, read-only detection in the agent, reporting through existing telemetry, and a console page that shows pass or fail per control with a short fix text. Nothing runs code, nothing changes settings, no new tray behaviour, and the agent memory budget stays small.

## 2. Measured baseline (the physics)

All agent-side numbers below are TARGET until measured on a real device. No measured numbers are invented.

- Existing posture check groups: 6 (protection, updates, accounts, network, data, backup) â€” internal/posture/types.go
- AI posture controls in this pack: 12 (Section 3)
- Agent memory added by AI posture checks: TARGET below 2 MiB RSS
- Detection per control: TARGET under 200 ms, read only, no process starts except where existing collectors already start one
- Detection frequency: once per inventory interval (1 hour default)
- Console page load: TARGET under 1 s for a device with 12 controls

Every TARGET is validated by test after implementation.

## 3. Components and contracts (the chemistry)

### 3.1 AI posture policy pack (server, new file)

A JSON policy pack file is shipped inside the server binary (embedded), versioned and signed exactly like other policy packs: it follows the internal/release signing pattern (Ed25519 over canonical JSON, release_signing key set, release_counter anti-rollback floor per key_id, created_at and expires_at in RFC3339). The agent verifies the signature before applying it. An unsigned, expired, stale or wrong-key pack is ignored and the device keeps the last good pack.

Pack shape (Ruru's own design):
- pack_version: integer, monotonic
- release_counter: integer, anti-rollback floor per key
- created_at, expires_at: RFC3339
- key_id: references a release signing key
- signature: Ed25519 over canonical JSON
- controls: list of { id, title, group, weight, check, pass_when, fix_text, applies_to }

Each control id cites the AI Risk Repository control code (for example GOV-01) as a reference. Wording is Ruru's own.

### 3.2 Agent detection (internal/agent, new ai_posture module)

Read-only checks. No new tray IPC, no registry writes, no file writes, no outbound network calls beyond the existing mTLS report channel.

1. GOV-01 AI system inventory: scan running processes for local LLM runtimes (Ollama, LM Studio, llama.cpp executables) using the existing process inventory.
2. SUP-05 Plugin and MCP server vetting: read MCP server configuration files of common AI tools (Claude Desktop, Cursor, VS Code) â€” read only, never send secret values.
3. DAT-04 Data minimisation: read AI runtime config files and flag cloud data sharing or training opt-in settings â€” read only, hostnames and flags only, no secret values.
4. AGT-01 Least privilege for local agents: check whether detected AI agent processes run with admin or root privileges.
5. AGT-10 Secrets isolation for local agents: scan AI config files for plaintext model API keys stored in world-readable locations â€” report presence, never reveal the key value.
6. ACC-06 Exposed AI services: enumerate listening TCP ports of local model APIs and flag any bound to a non-loopback address.
7. AGT-02 Agent tool-use approval: read AI agent config for require-approval-before-action setting â€” read only.
8. DAT-01 Data location: heuristic check that model files live on local storage, not inside a sync folder â€” read only.
9. GOV-02 AI inventory completeness: meta check that every detected AI runtime is reported in the telemetry.
10. SUP-02 Third-party AI service vetting: enumerate configured AI cloud API endpoints â€” hostnames only, no secrets.
11. ACC-02 Unauthorized AI access: detect whether a local model API accepts connections without authentication â€” read only.
12. GOV-03 AI system decommission: compare detected runtime versions against the pack's supported versions â€” read only.

Results are reported through existing telemetry: each control becomes a posture check entry in the agent Report (internal/agent/report/report.go, Report.PostureChecks) sent on the existing POST /agent/v1/report over the existing mTLS session. No new endpoint, no new IPC, no new network behaviour.

### 3.3 Console (console/src)

New AI Posture page per client and device: lists the 12 controls with pass / fail / unknown state, weight, short fix text, and the control code reference (for example GOV-01) with the the AI Risk Repository site URL. Data comes from a server API route with session auth, Client scoping and a server role check. The page is read only: no write path, no CSRF state change, no audit entry needed for reads, and no passkey step up because nothing weakens protection or runs code.

## 4. Threat model

Assets: the list of AI tooling on each endpoint; the AI posture pack; the console page data.

Attackers in scope:
- Compromised server: could serve a forged pack. Control: agent verifies Ed25519 signature against pinned release key; unsigned packs ignored.
- Malicious Client user or rogue technician: could try to read AI posture data for another tenant's devices. Control: tenant_id on every table, withClient scoping, server role check.
- Local non-admin user on an endpoint: could try to tamper with detection. Control: detection is read only; the agent reports what it sees; no local write surface added.
- Replay: an old valid pack re-served. Control: release_counter anti-rollback; expiry check.

Out of scope: AI model supply-chain compromise (model file tampering), cloud AI service behaviour, a user choosing to run untrusted AI. These are noted in QUESTIONS.

For each abuse case the test is: agent rejects unsigned pack; agent applies anti-rollback; console shows only the caller's tenant devices; no agent writes occur.

## 5. Invariants

- No new tray IPC, registry, file or network behaviour is added by this feature. Test: new ai_posture tests assert read-only; existing behaviour tests unchanged.
- The agent never sends secret values (API keys, tokens) to the server. Test: sanitizer unit tests on ai_posture output.
- Every AI posture table has tenant_id, FORCE ROW LEVEL SECURITY with ruru_tenant_isolation policy, grants to ruru_app, strict CHECK limits. Test: rls_invariant_test.go style test.
- The pack signature is verified before use; an unsigned pack is ignored. Test: pack parse/verify unit test with tampered signature.
- Release counter is monotonic per key (anti-rollback). Test: verify function rejects counter <= floor.
- The console AI Posture page is read only; no passkey step up is required because nothing weakens protection or runs code. Test: route has session auth and role check only, no step-up requirement.

Each invariant has a named test.

## 6. Failure modes and safe behaviour

- Pack signature fails: agent keeps last good pack, logs the reason, continues normal operation. Fail closed for new pack, fail open for existing protection.
- One detection check errors: that control reports unknown with reason; other controls still report. Never leaves the device unreachable.
- Console API error: page shows an error state saying what happened and what to do, never a raw error code.
- Offline agent: last reported AI posture remains visible until a new report arrives; no stale pass/fail is promoted to pass.

Default: fail closed for security (unsigned pack ignored), fail open only for availability of protection already in place.

## 7. Options considered

Option A (chosen): read-only detection packaged as a signed JSON policy pack, reported through existing telemetry, console page only. It is the smallest honest slice.

Option B: add agent-side remediation (disable AI runtimes, close ports). Rejected: this task is read only; remediation requires signed commands and passkey step up, a later slice.

Option C: do nothing. Rejected: customers have no visibility into local AI tooling, a growing endpoint risk.

Cost of winning option: one new agent module, one embedded signed JSON file, one server API route, one console page; no migration unless a findings table is added.

## 8. Calibration and statistics

No production numbers are measured yet. All are TARGET:
- Agent AI posture memory: TARGET below 2 MiB RSS
- Per-control detection latency: TARGET under 200 ms
- Console page load: TARGET under 1 s
- Tests: unit tests for each control (pass, fail, unknown, error), pack verify test with tampered signature, RLS test for 2 tenants, console uitest check for the AI Posture page.

These will be measured and replaced with real numbers in the implementation PR.

## 9. Test plan

- Unit: pack parse and verify (valid signature, tampered signature, wrong key, expired, rollback).
- Unit: each of the 12 detection checks with synthetic input (pass, fail, unknown, error).
- Unit: sanitizer confirms no secret values in output.
- Real PostgreSQL: 2-tenant walker test confirming a Client user sees only their tenant's AI posture rows.
- Console: uitest check that the AI Posture page renders controls, pass / fail / unknown states and fix text, and that a read-only page requires no passkey step up.
- No fuzz needed (no new network or file parser beyond existing collectors; if a parser is added, add fuzz per B-059).

## 10. Rollout and rollback

- Ship pack version 1 embedded in the server, disabled behind a feature flag until approved.
- Enable flag per installation; agents pick up the pack on the next policy check in.
- Rollback: clear the feature flag; devices keep the last good pack; console page hidden.
- No migration unless a findings table is added; if added, migration 0068 with tenant_id and FORCE ROW LEVEL SECURITY.

## 11. Acceptance criteria

- docs/design/AI-POSTURE.md says Status: APPROVED and names the approver.
- Pack file exists, versioned, Ed25519 signed, verified by agent before use.
- Agent detects Ollama, LM Studio and llama.cpp when present, reports unknown when absent, never sends secrets.
- Console AI Posture page shows 12 controls per device with pass / fail / unknown and a short fix text.
- Tenant isolation: Client user sees only their tenant's devices.
- No new tray IPC, registry, file or network behaviour.
- gofmt, go vet, go test pass for touched Go packages; console check, lint and build pass.

## 12. Review log

- Gemini hostile review: pending
- Antigravity review: pending
- Claude verify: pending
- Sam approval: pending (required before code)

## QUESTIONS for Claude (licence and attribution â€” do not guess)

1. What is the licence of the AI Risk Repository site (AI Risk Repository)? Are we permitted to cite control codes (GOV-01, SUP-05, etc.) and the site URL in our design doc and code comments?
2. Does the AI Risk Repository site require specific attribution wording? If so, where should it appear (design doc, code comments, THIRD_PARTY.md, console UI)?
3. May we derive our own control wording from the repository, or must we use their exact text? We intend to write our own short wording and cite the control code as a reference.
4. Should control code citations and the source URL appear in the shipped policy pack JSON, the console UI, or both?
5. Is citing the AI Risk Repository site a dependency that must be recorded in THIRD_PARTY.md with its licence?

I have not read the AI Risk Repository site and have not copied any of its text. All control titles and descriptions above are Ruru's own.

