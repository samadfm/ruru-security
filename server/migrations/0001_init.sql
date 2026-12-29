-- SPDX-License-Identifier: AGPL-3.0-only
-- Ruru Server schema v0.1 (T-032). See docs/DATA_MODEL.md.
-- Run as the migration role (ruru_owner). The runtime role ruru_app never owns
-- tables, never bypasses row level security, and has no rights on partitions.

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Tenant context ------------------------------------------------------------
-- The Server sets, per transaction:  SET LOCAL ruru.tenant_ids = '<uuid>[,<uuid>...]'
-- Missing or empty setting means no tenant rows are visible (fail closed).
CREATE OR REPLACE FUNCTION ruru_tenants() RETURNS uuid[]
LANGUAGE sql STABLE AS $$
  SELECT COALESCE(
           string_to_array(NULLIF(current_setting('ruru.tenant_ids', true), ''), ',')::uuid[],
           ARRAY[]::uuid[])
$$;

-- Installation level tables (not tenant scoped) -----------------------------
CREATE TABLE installation (
  id            boolean PRIMARY KEY DEFAULT true CHECK (id),  -- exactly 1 row
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  created_at    timestamptz NOT NULL DEFAULT now(),
  licence       bytea,                      -- signed licence envelope (ruru-licence-v1)
  setup_done    boolean NOT NULL DEFAULT false
);

CREATE TABLE admins (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email          text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) <= 254),
  display_name   text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 128),
  password_hash  text NOT NULL,             -- argon2id encoded string
  is_owner       boolean NOT NULL DEFAULT false,
  disabled_at    timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE admin_mfa (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id       uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  kind           text NOT NULL CHECK (kind IN ('webauthn','totp')),
  credential_id  bytea,
  public_key     bytea,
  sign_count     bigint NOT NULL DEFAULT 0,
  secret_ct      bytea,                     -- encrypted TOTP secret
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE admin_sessions (
  token_hash     bytea PRIMARY KEY,         -- SHA-256 of the session token
  admin_id       uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  ip             inet
);

CREATE TABLE tenants (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name           text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  country        text CHECK (country ~ '^[A-Z]{2}$'),
  plan_modules   text[] NOT NULL DEFAULT ARRAY['antivirus','posture','inventory']::text[],
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  created_at     timestamptz NOT NULL DEFAULT now()
);

-- Tenant scoped tables -------------------------------------------------------
CREATE TABLE admin_roles (
  admin_id   uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  role       text NOT NULL CHECK (role IN ('owner','admin','analyst','viewer')),
  PRIMARY KEY (admin_id, tenant_id)
);

CREATE TABLE device_groups (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  parent_id  uuid REFERENCES device_groups(id) ON DELETE CASCADE,
  UNIQUE (tenant_id, name)
);

CREATE TABLE enrollment_tokens (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  group_id         uuid REFERENCES device_groups(id) ON DELETE SET NULL,
  token_hash       bytea NOT NULL UNIQUE,   -- SHA-256 of the token; the token itself is never stored
  expires_at       timestamptz NOT NULL,
  max_uses         integer NOT NULL CHECK (max_uses BETWEEN 1 AND 100000),
  uses             integer NOT NULL DEFAULT 0 CHECK (uses >= 0),
  require_approval boolean NOT NULL DEFAULT false,
  revoked_at       timestamptz,
  created_by       uuid REFERENCES admins(id),
  created_at       timestamptz NOT NULL DEFAULT now(),
  CHECK (uses <= max_uses)
);

CREATE TABLE devices (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  group_id             uuid REFERENCES device_groups(id) ON DELETE SET NULL,
  status               text NOT NULL CHECK (status IN ('pending','active','revoked')),
  hostname             text CHECK (length(hostname) <= 255),
  os                   text CHECK (os IN ('windows','linux','macos')),
  os_version           text CHECK (length(os_version) <= 64),
  arch                 text CHECK (length(arch) <= 16),
  agent_version        text CHECK (length(agent_version) <= 32),
  facts                jsonb NOT NULL DEFAULT '{}'::jsonb,  -- untrusted display data
  critical_asset       boolean NOT NULL DEFAULT false,      -- never isolated automatically
  enabled_modules      text[] NOT NULL DEFAULT ARRAY[]::text[],
  policy_version_held  bigint NOT NULL DEFAULT 0,
  last_command_seq     bigint NOT NULL DEFAULT 0,
  posture_score        smallint CHECK (posture_score BETWEEN 0 AND 100),
  enrolled_at          timestamptz NOT NULL DEFAULT now(),
  last_seen_at         timestamptz
);
CREATE INDEX devices_tenant_idx ON devices (tenant_id, status);

CREATE TABLE device_certs (
  serial      text PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id   uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  not_before  timestamptz NOT NULL,
  not_after   timestamptz NOT NULL,
  revoked_at  timestamptz
);

CREATE TABLE policies (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  module      text NOT NULL,
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  settings    jsonb NOT NULL,
  revision    integer NOT NULL DEFAULT 1,
  updated_by  uuid REFERENCES admins(id),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE policy_history (               -- version history and rollback (ADR-024)
  policy_id   uuid NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  revision    integer NOT NULL,
  settings    jsonb NOT NULL,
  changed_by  uuid REFERENCES admins(id),
  changed_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (policy_id, revision)
);

CREATE TABLE policy_assignments (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  policy_id   uuid NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  scope       text NOT NULL CHECK (scope IN ('tenant','group','device')),
  scope_id    uuid,                         -- null for tenant scope
  PRIMARY KEY (policy_id, scope, scope_id)
);

CREATE TABLE effective_policies (           -- what each device should run, already signed
  device_id   uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  version     bigint NOT NULL,
  envelope    bytea NOT NULL,               -- ruru-policy-v1 signed envelope
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE command_requests (             -- 1 admin request, possibly many devices
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id          uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  cmd                text NOT NULL,
  args               jsonb NOT NULL DEFAULT '{}'::jsonb,
  device_ids         uuid[] NOT NULL CHECK (cardinality(device_ids) BETWEEN 1 AND 10000),
  requested_by       uuid NOT NULL REFERENCES admins(id),
  approvals_needed   smallint NOT NULL DEFAULT 0 CHECK (approvals_needed BETWEEN 0 AND 3),
  status             text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','sent','expired')),
  created_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE command_approvals (
  request_id   uuid NOT NULL REFERENCES command_requests(id) ON DELETE CASCADE,
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  admin_id     uuid NOT NULL REFERENCES admins(id),
  assertion    bytea NOT NULL,              -- WebAuthn assertion over the payload hash
  approved_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (request_id, admin_id)
);

CREATE TABLE commands (                     -- 1 signed command per device
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id   uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  request_id  uuid REFERENCES command_requests(id),
  seq         bigint NOT NULL,
  envelope    bytea NOT NULL,               -- ruru-cmd-v1 signed envelope
  status      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','delivered','done','failed','expired')),
  result      jsonb,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  UNIQUE (device_id, seq)
);

CREATE TABLE cases (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  title       text NOT NULL CHECK (length(title) <= 256),
  severity    text NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  status      text NOT NULL DEFAULT 'new' CHECK (status IN ('new','investigating','resolved','false_positive')),
  assignee    uuid REFERENCES admins(id),
  alert_count integer NOT NULL DEFAULT 0 CHECK (alert_count BETWEEN 0 AND 200),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE alerts (
  id          uuid PRIMARY KEY,             -- UUID v7 from the agent or Server
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id   uuid REFERENCES devices(id) ON DELETE SET NULL,
  case_id     uuid REFERENCES cases(id) ON DELETE SET NULL,
  source      text NOT NULL CHECK (source IN ('endpoint','email','identity','network')),
  rule_id     text NOT NULL CHECK (length(rule_id) <= 32),
  severity    text NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  title       text NOT NULL CHECK (length(title) <= 128),
  status      text NOT NULL DEFAULT 'new' CHECK (status IN ('new','acknowledged','resolved','false_positive')),
  detail      jsonb NOT NULL,
  created_at  timestamptz NOT NULL
);
CREATE INDEX alerts_tenant_status_idx ON alerts (tenant_id, status, created_at DESC);

CREATE TABLE software_inventory (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id   uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name        text NOT NULL CHECK (length(name) <= 256),
  version     text CHECK (length(version) <= 64),
  publisher   text CHECK (length(publisher) <= 256),
  seen_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (device_id, name, version)
);

CREATE TABLE connectors (                   -- email and identity integrations
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind          text NOT NULL CHECK (kind IN ('m365_detect','m365_respond','google_gmail','google_reports','o365_activity')),
  config        jsonb NOT NULL DEFAULT '{}'::jsonb,
  secret_ct     bytea,                      -- encrypted with a key held outside the database
  status        text NOT NULL DEFAULT 'disabled' CHECK (status IN ('disabled','active','error')),
  created_at    timestamptz NOT NULL DEFAULT now()
);

-- Events: partitioned by day ------------------------------------------------
CREATE TABLE events (
  tenant_id   uuid NOT NULL,
  device_id   uuid,
  event_id    uuid NOT NULL,
  event_time  timestamptz NOT NULL,
  category    text NOT NULL,
  action      text NOT NULL,
  data        jsonb NOT NULL,
  PRIMARY KEY (event_time, event_id)        -- also the dedupe key for retries
) PARTITION BY RANGE (event_time);
CREATE INDEX events_tenant_time_idx ON events (tenant_id, event_time DESC);

-- Creates 1 daily partition with RLS enabled on the partition itself, and
-- grants nothing on it to ruru_app (the app may only use the parent).
CREATE OR REPLACE FUNCTION ruru_create_events_partition(day date) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
  part text := format('events_%s', to_char(day, 'YYYYMMDD'));
BEGIN
  EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF events FOR VALUES FROM (%L) TO (%L)',
                 part, day, day + 1);
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', part);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', part);
  EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', part);
  EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (tenant_id = ANY (ruru_tenants())) WITH CHECK (tenant_id = ANY (ruru_tenants()))', part);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', part);
END $$;

-- Audit log: append only ----------------------------------------------------
CREATE TABLE audit_log (
  id          bigserial PRIMARY KEY,
  tenant_id   uuid,                         -- null for installation level actions
  actor       text NOT NULL,                -- admin id, device id or 'system'
  action      text NOT NULL,
  target      text,
  details     jsonb NOT NULL DEFAULT '{}'::jsonb,
  at          timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION ruru_audit_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append only';
END $$;
CREATE TRIGGER audit_no_update BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION ruru_audit_append_only();

-- Row level security on every tenant scoped table ---------------------------
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['admin_roles','device_groups','enrollment_tokens','devices','device_certs',
                           'policies','policy_history','policy_assignments','effective_policies',
                           'command_requests','command_approvals','commands','cases','alerts',
                           'software_inventory','connectors','events']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (tenant_id = ANY (ruru_tenants())) WITH CHECK (tenant_id = ANY (ruru_tenants()))', t);
  END LOOP;
END $$;

-- tenants table: visible only for tenants in context
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_self ON tenants USING (id = ANY (ruru_tenants())) WITH CHECK (id = ANY (ruru_tenants()));

-- audit_log: tenant rows only for that tenant; installation rows only when ruru.installation_admin is on
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_read ON audit_log FOR SELECT
  USING (tenant_id = ANY (ruru_tenants())
         OR (tenant_id IS NULL AND current_setting('ruru.installation_admin', true) = 'on'));
CREATE POLICY audit_insert ON audit_log FOR INSERT
  WITH CHECK (tenant_id IS NULL OR tenant_id = ANY (ruru_tenants()));

-- Same-tenant foreign keys ---------------------------------------------------
-- Foreign key checks bypass RLS, so a plain FK would let Client A point at a
-- Client B row. Every child to parent link also matches on tenant_id.
ALTER TABLE device_groups    ADD CONSTRAINT device_groups_tenant_id_key    UNIQUE (tenant_id, id);
ALTER TABLE devices          ADD CONSTRAINT devices_tenant_id_key          UNIQUE (tenant_id, id);
ALTER TABLE policies         ADD CONSTRAINT policies_tenant_id_key         UNIQUE (tenant_id, id);
ALTER TABLE command_requests ADD CONSTRAINT command_requests_tenant_id_key UNIQUE (tenant_id, id);
ALTER TABLE cases            ADD CONSTRAINT cases_tenant_id_key            UNIQUE (tenant_id, id);

ALTER TABLE device_groups      ADD FOREIGN KEY (tenant_id, parent_id)  REFERENCES device_groups (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE enrollment_tokens  ADD FOREIGN KEY (tenant_id, group_id)   REFERENCES device_groups (tenant_id, id) ON DELETE SET NULL (group_id);
ALTER TABLE devices            ADD FOREIGN KEY (tenant_id, group_id)   REFERENCES device_groups (tenant_id, id) ON DELETE SET NULL (group_id);
ALTER TABLE device_certs       ADD FOREIGN KEY (tenant_id, device_id)  REFERENCES devices (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE effective_policies ADD FOREIGN KEY (tenant_id, device_id)  REFERENCES devices (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE commands           ADD FOREIGN KEY (tenant_id, device_id)  REFERENCES devices (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE commands           ADD FOREIGN KEY (tenant_id, request_id) REFERENCES command_requests (tenant_id, id);
ALTER TABLE command_approvals  ADD FOREIGN KEY (tenant_id, request_id) REFERENCES command_requests (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE policy_history     ADD FOREIGN KEY (tenant_id, policy_id)  REFERENCES policies (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE policy_assignments ADD FOREIGN KEY (tenant_id, policy_id)  REFERENCES policies (tenant_id, id) ON DELETE CASCADE;
ALTER TABLE alerts             ADD FOREIGN KEY (tenant_id, device_id)  REFERENCES devices (tenant_id, id) ON DELETE SET NULL (device_id);
ALTER TABLE alerts             ADD FOREIGN KEY (tenant_id, case_id)    REFERENCES cases (tenant_id, id) ON DELETE SET NULL (case_id);
ALTER TABLE software_inventory ADD FOREIGN KEY (tenant_id, device_id)  REFERENCES devices (tenant_id, id) ON DELETE CASCADE;
-- Not expressible as FKs (checked by the Server inside the tenant transaction,
-- where RLS hides other tenants): policy_assignments.scope_id and
-- command_requests.device_ids.

-- Runtime role privileges ---------------------------------------------------
-- ruru_app: LOGIN, NOSUPERUSER, NOBYPASSRLS, created outside this migration.
GRANT USAGE ON SCHEMA public TO ruru_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  admin_roles, device_groups, enrollment_tokens, devices, device_certs, policies,
  policy_history, policy_assignments, effective_policies, command_requests,
  command_approvals, commands, cases, alerts, software_inventory, connectors, tenants
  TO ruru_app;
GRANT SELECT, INSERT ON events TO ruru_app;               -- parent only, never partitions
GRANT SELECT, INSERT ON audit_log TO ruru_app;
GRANT USAGE ON SEQUENCE audit_log_id_seq TO ruru_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON admins, admin_mfa, admin_sessions TO ruru_app;
GRANT SELECT, UPDATE ON installation TO ruru_app;
GRANT EXECUTE ON FUNCTION ruru_tenants() TO ruru_app;
REVOKE EXECUTE ON FUNCTION ruru_create_events_partition(date) FROM PUBLIC;

COMMIT;
