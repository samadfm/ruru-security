# Ruru Server Data Model v0.1 (T-032)

Schema: server/migrations/0001_init.sql. Database: PostgreSQL 16 or newer.

## 1. Roles

| Role | Purpose | Rights |
|---|---|---|
| ruru_owner | Runs migrations, creates daily partitions | Owns tables. NOSUPERUSER, NOBYPASSRLS. Still subject to RLS because every table uses FORCE ROW LEVEL SECURITY. |
| ruru_app | The running Server | SELECT, INSERT, UPDATE, DELETE on tenant tables. SELECT and INSERT only on events and audit_log. No rights on partitions, no rights to create partitions. |

The Server never connects as a superuser. The installer creates both roles with separate random passwords.

## 2. Tenant context

Every request runs inside 1 transaction that starts with:

    SET LOCAL ruru.tenant_ids = '<client uuid>[,<client uuid>...]'

The list comes from admin_roles for the signed in admin, never from the request. An MSP admin with 20 clients gets 20 ids; a client admin gets 1. If the setting is missing or empty, every tenant table returns 0 rows (fail closed). A malformed value raises an error, it never widens access.

## 3. Tables

Installation level (no tenant): installation (1 row, licence envelope), admins, admin_mfa, admin_sessions.

Tenant level, all with tenant_id and RLS: tenants (Clients, with plan_modules), admin_roles, device_groups, enrollment_tokens (SHA-256 hash only), devices (enabled_modules, policy_version_held, last_command_seq), device_certs, policies, policy_history, policy_assignments, effective_policies (signed envelope per device), command_requests, command_approvals (WebAuthn assertion), commands (1 signed envelope per device, unique per device and seq), cases, alerts, software_inventory, connectors (encrypted secrets), events, audit_log.

Module entitlement (ADR-025) maps to 3 layers: installation.licence (what this install may use), tenants.plan_modules (what this Client is allowed), devices.enabled_modules (what the admin ticked for this device). The Server computes the intersection before signing an effective policy.

## 4. Isolation rules

1. RLS enabled and forced on every tenant table and on every events partition.
2. Policy: tenant_id = ANY (ruru_tenants()) for both reading and writing, so a row can not be moved into another Client by UPDATE.
3. Foreign keys bypass RLS, so every child to parent link also matches tenant_id through a composite key (UNIQUE (tenant_id, id) on the parent). Without this, Client A could attach a device to a Client B group. This was found in testing and fixed.
4. Links that can not be foreign keys (policy_assignments.scope_id, command_requests.device_ids) are checked by the Server inside the tenant transaction, where other tenants are invisible.
5. audit_log: a trigger blocks UPDATE, DELETE and TRUNCATE; ruru_app has no UPDATE or DELETE rights anyway. Installation level rows are readable only when ruru.installation_admin is on.
6. events: partitioned by day; ruru_app may only use the parent table, so direct partition access is denied. Retention drops whole partitions (run by ruru_owner from the maintenance job).

## 5. Sizes and growth

Events are the only high volume table. Insert path uses COPY into the parent. Primary key (event_time, event_id) makes retries idempotent. Default retention: 30 days of events, alerts and cases kept 1 year, audit log kept 1 year then exported.

## 6. Test results (2026-12-01, PostgreSQL 16.15)

Run: create roles, apply 0001_init.sql as ruru_owner, tests/seed.sql as ruru_owner, tests/rls_isolation.sql as ruru_app.

| Test | Expected | Result |
|---|---|---|
| T1 no context | 0 rows everywhere | Pass |
| T2 tenant A context | only A rows | Pass |
| T3 insert a B row while in A | RLS error | Pass |
| T4 move A device to B by UPDATE | RLS error | Pass |
| T5 read a partition directly | permission denied | Pass |
| T6 update audit_log | denied | Pass |
| T7 audit insert for another tenant | RLS error | Pass |
| T8 malformed tenant list | error, no leak | Pass |
| T9 MSP admin with 2 clients | both visible | Pass |
| T10 app creates partition | permission denied | Pass |
| T11 A device linked to B group | FK error | Pass after fix |

## 7. Open items

1. Server code must open every request with the SET LOCAL above. Antigravity: please add a Go test that fails if any query runs without it.
2. Partition maintenance job: create 3 days ahead, drop past retention.
3. Connector secrets: key held in a file outside the database (ADR-024 section on secrets).
