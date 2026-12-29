# B-067 Typed scope transactions (design first)

Status: APPROVED 2026-12-15 20:40 NZT by Claude after Gemini hostile review round 1 (6 findings: 5 accepted, 1 corrected after Claude checked the code). Antigravity review of the Phase 1 diff still required before Phase 2.

1. Problem and goal
Round 13 found 7 store methods that ran with the installation flag off against tables whose policy needs it on. Full audit A1 found that Admin.IsMSPScope returns true for Technician and MSP Read Only, which gives them installation wide rights. Both are the same design flaw: security scope is chosen by the caller as a pair of booleans, InInstallation(ctx, auditAdmin, mspScope, fn). A new store method written by anyone (or any model) can pick the wrong pair and the compiler will not object. Goal: make the wrong scope impossible to write, and make the right scope come from a verified principal, never from a literal.

2. Measured baseline (snapshot 891def9)
1. 134 non test call sites of InInstallation in 8 files: api/pgstore.go 82, auth/pgstore.go 36, api/commands_store.go 6, api/releases.go 4, api/audit.go 2, and 1 each in serverdb, rollout_offer, install_codes, pgstore_agent.
2. Flag pairs used: (true,false) 67 sites, (false,false) 66 sites, 1 other. The pair (true,true) and (false,true) do not appear at call sites, so msp scope reaches the database only through InTenants.
3. serverdb.run sets 3 transaction local settings in 1 round trip: ruru.tenant_ids, ruru.installation_admin, ruru.msp_scope.
4. TARGET to measure before code: transaction setup cost p50 and p95 on the disposable PostgreSQL 16, 1,000 transactions, 30 runs.

3. Components and contracts
1. internal/serverdb is the only door to PostgreSQL and today exposes InTenants(ctx, tenants, mspScope, fn) and InInstallation(ctx, auditAdmin, mspScope, fn).
2. internal/server/auth builds the verified Principal (session or agent certificate). internal/server/api handlers call store methods. Stores call serverdb.
3. The flaw is in the contract between stores and serverdb: the store decides the scope.
New contract: the store method receives a Scope value it cannot construct. Only the auth package (from a verified session or certificate) and a small registry of named system jobs can construct one. serverdb accepts only Scope.

4. Threat model
1. Rogue technician or read only user tries to reach installation wide data or writes: stopped because Scope for those roles is ClientScope limited to assigned Clients and read only is enforced in the type (ReadOnlyScope has no write method).
2. A new endpoint written with the wrong scope: compile error, no Scope available except the one the middleware attached for that route class.
3. Background job with excess power: system scope needs a registered job name, logged in audit, and a per job list of allowed tables checked in tests.
4. Pre authentication lookups (login by email, invite token, install code): AnonymousLookupScope with only the columns and tables needed, listed in a table in this doc.
5. Agent calls: AgentScope is built from the verified mTLS certificate subject and carries exactly 1 device and 1 tenant.
Out of scope: a compromised database superuser, covered by role checks in Open.

5. Invariants
1. I1 No exported function in serverdb accepts a bool that selects privilege (lint rule rurulint plus semgrep rule, tested by a fixture).
2. I2 Scope constructors live only in internal/server/auth and internal/server/systemjobs (go vet style import check test).
3. I3 Technician and MSP Read Only can never produce MSPAdminScope (unit test over the whole role matrix, 100 percent of roles by 100 percent of scope constructors).
4. I4 Every exported store method takes a Scope as its first parameter after ctx (reflection test over store interfaces).
5. I5 For every table with a policy, a database test proves 3 things: no tenant sees another tenant, ClientScope sees only its Clients, and AnonymousLookupScope sees nothing outside its list.
6. I6 The route walker visits every registered route as every role and the count of visited routes equals the count of registered routes (denominator printed, any gap fails).

6. Failure modes
1. Missing or invalid principal: no Scope, request fails 401 before any query.
2. Scope with empty tenant list: query returns no rows, never all rows.
3. Settings not applied (set_config fails): transaction aborts.
4. Pool connection reused: settings are transaction local, tested with 2 sequential transactions of different scopes on 1 connection.

7. Options considered
1. Keep booleans and add review rules: rejected, the flaw returned in 2 rounds with reviews in place.
2. Typed Scope values built only from a verified principal (chosen): compile time protection, small runtime cost.
3. Move all scope logic into PostgreSQL security definer functions: strong, but 61 migrations and every query would change; rejected for now, kept as a later hardening step.
4. Do nothing: leaves a known Critical class open.
Cost of option 2: touching 134 call sites in 8 files, about 2 days of queue work, done in phases so the build stays green.

8. Calibration and statistics
1. Setup cost: p50 and p95 of transaction setup before and after, 1,000 transactions per run, 30 runs, accept at most 5 percent slower at p95.
2. Mutation test: flip each condition in the Scope constructors and require at least 90 percent of mutants to be killed by tests (go-mutesting or a small own tool).
3. Coverage: role by route matrix coverage 100 percent, with the matrix size printed.

9. Test plan
Unit tests for constructors, property tests for the role matrix, a real PostgreSQL test per policy table (I5), the 2 tenant route walker (I6), a reflection test (I4), a lint fixture (I1), upgrade test on a restored copy of the live database, manual Sam test: log in as owner, msp admin, technician, read only, client admin and check 5 pages each.

10. Rollout and rollback
Phase 0: classify all 134 sites into the categories (client, msp admin, system job, anonymous lookup, agent) in a generated table committed to docs. Phase 1: add Scope types next to the old function. Phase 2: migrate package by package, each commit green. Phase 3: unexport the old function, enable lint rule. Phase 4: DB tests and walker. Rollback: each phase is its own commit.

11. Acceptance criteria
1. 0 call sites of the old function remain. 2. I1 to I6 all have passing tests. 3. Setup cost within 5 percent at p95. 4. Mutation kill rate at least 90 percent. 5. CI green on the final commit. 6. Gemini and Antigravity reviews closed.

12. Review log
Gemini hostile review: not yet. Antigravity: not yet. Claude verify: pending. Sam: n/a.

13. Review round 1 (Gemini, 2026-12-15) and decisions
1. Zero value and nil bypass of Scope (Critical, accepted). Scope becomes a sealed interface with an unexported marker method, implemented only by unexported concrete types inside internal/serverdb. serverdb.run rejects a nil or unknown Scope with ErrInvalidScope before any connection is used. Builders are reachable only through hooks registered by auth and systemjobs at init. Test: passing nil, a zero value and a foreign type all fail closed.
2. AnonymousLookupScope must not use ruru.installation_admin (Critical, accepted). Add a 4th transaction setting ruru.auth_lookup and ADDITIVE SELECT only policies (PostgreSQL combines permissive policies with OR, so adding them cannot break the old binary) on exactly the tables pre login lookups need (found in Phase 0, expected admins, admin_invites, install_codes, admin recovery lookup). No access to smtp_settings, admin_recovery_codes secrets, audit log or feature flags. SystemJobScope sets ruru.job_name and each job has a table allow list enforced in serverdb statement checks, not only in tests.
3. Role matrix (High, accepted). Claude verified the code has 9 real roles plus none: owner, msp_admin, technician, msp_read_only, client_admin, analyst, viewer, escalation_partner, client_read_only. I3 now covers all 9. Read only scopes (msp_read_only, viewer, analyst, client_read_only) run the transaction as SET TRANSACTION READ ONLY so the database itself refuses writes. Technician and escalation_partner get ClientScope limited to assigned Clients with no write on installation tables.
4. Legacy tables and USING (true) (High, partly wrong). Claude checked all migrations: there is NO USING (true) or WITH CHECK (true) policy anywhere. The earlier semgrep finding about it came from the rule fixture files in .semgrep, not from a real policy. 116 tables already have FORCE ROW LEVEL SECURITY and a pg_catalog invariant test exists. Accepted part: I5 is extended to fail if any table in public lacks relforcerowsecurity or has a policy whose qualifier is a literal true, with a small named allow list (schema_migrations).
5. Phase order (High, accepted). I5 policy tests and the I6 route walker move into Phase 1 so every Phase 2 commit is checked against real PostgreSQL 16. B-067 stays schema neutral except the additive policies in item 2, so the previous binary keeps working after the migration. The live database rehearsal (backup, restore into the disposable instance, migrate) runs before Phase 3 unexports the old function.
6. Reflection test gaps (Medium, accepted with a change). Claude found that many api files import pgx only for the pgx.Tx type inside callbacks, so a blanket import ban would fail. Rule I1b becomes: pgxpool, database/sql and any pool or connection acquisition are forbidden outside internal/serverdb and cmd migrations; pgx.Tx stays allowed inside callbacks. I4 covers exported and unexported store methods.
7. SECURITY DEFINER question. Gemini and Claude agree: keep Scope plus transaction local settings plus FORCE RLS. Use SECURITY DEFINER only for 2 or 3 tiny audited pre login functions if item 2 proves too wide, with a fixed search_path and no dynamic SQL.
