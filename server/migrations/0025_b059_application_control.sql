-- SPDX-License-Identifier: AGPL-3.0-only
-- Application control with WDAC supplemental policies.
-- Audit mode first (logs what would be blocked), allow lists per template (publisher, path, hash),
-- enforce mode only after audit period with step up. Never blocks Windows components or Ruru agent.
-- FORCE ROW LEVEL SECURITY on all tenant tables.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Application control settings per policy template.
-- Mode: 'off' | 'audit' | 'enforce'
-- Audit period: minimum days in audit before enforce can be enabled (default 7, max 30).
-- Step up required to transition from audit to enforce.
CREATE TABLE policy_template_app_control (
  template_id        uuid PRIMARY KEY REFERENCES policy_templates(id) ON DELETE CASCADE,
  tenant_id          uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  mode               text NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'audit', 'enforce')),
  audit_period_days  int  NOT NULL DEFAULT 7 CHECK (audit_period_days BETWEEN 1 AND 30),
  audit_started_at   timestamptz,
  enforce_requested  boolean NOT NULL DEFAULT false,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, template_id)
);

ALTER TABLE policy_template_app_control ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_template_app_control FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON policy_template_app_control
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Allow list entries per template.
-- Type: 'publisher' (certificate thumbprint), 'path' (full filesystem path with wildcards), 'hash' (SHA-256).
-- Entries are allow rules that supplement the WDAC deny policy.
CREATE TABLE app_control_allow_list (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  template_id      uuid NOT NULL REFERENCES policy_templates(id) ON DELETE CASCADE,
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  type             text NOT NULL CHECK (type IN ('publisher', 'path', 'hash')),
  value            text NOT NULL CHECK (char_length(btrim(value)) BETWEEN 1 AND 512),
  friendly_name    text NOT NULL DEFAULT '' CHECK (char_length(friendly_name) <= 128),
  created_by       uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (template_id, type, value)
);

CREATE INDEX app_control_allow_list_template_type ON app_control_allow_list (template_id, type);

ALTER TABLE app_control_allow_list ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_control_allow_list FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON app_control_allow_list
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Application control audit events reported by agents.
-- Captures what would have been blocked in audit mode.
CREATE TABLE app_control_audit_events (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id          uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id          uuid NOT NULL,
  template_id        uuid NOT NULL REFERENCES policy_templates(id) ON DELETE RESTRICT,
  template_version   bigint NOT NULL CHECK (template_version >= 1),
  file_path          text NOT NULL CHECK (char_length(file_path) BETWEEN 1 AND 512),
  file_hash_sha256   text CHECK (file_hash_sha256 = '' OR (length(file_hash_sha256) = 64 AND file_hash_sha256 ~ '^[0-9a-f]+$')),
  publisher_thumbprint text,
  rule_type          text NOT NULL CHECK (rule_type IN ('publisher', 'path', 'hash', 'unknown')),
  action             text NOT NULL DEFAULT 'would_block' CHECK (action IN ('would_block', 'allowed_by_allow_list')),
  reported_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX app_control_audit_events_tenant_device_time
  ON app_control_audit_events (tenant_id, device_id, reported_at DESC);
CREATE INDEX app_control_audit_events_tenant_template_time
  ON app_control_audit_events (tenant_id, template_id, reported_at DESC);

ALTER TABLE app_control_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_control_audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON app_control_audit_events
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Device application control state (reported by agent via policy.apply results).
-- Tracks the effective mode and WDAC policy status per device.
CREATE TABLE device_app_control_state (
  device_id         uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  template_id       uuid NOT NULL REFERENCES policy_templates(id) ON DELETE RESTRICT,
  template_version  bigint NOT NULL CHECK (template_version >= 1),
  mode              text NOT NULL CHECK (mode IN ('off', 'audit', 'enforce')),
  wdac_policy_id    text,
  wdac_status       text NOT NULL DEFAULT 'unknown' CHECK (wdac_status IN ('unknown', 'applied', 'pending', 'failed', 'not_effective')),
  last_reported_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, device_id)
);

CREATE INDEX device_app_control_state_tenant_mode ON device_app_control_state (tenant_id, mode);

ALTER TABLE device_app_control_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_app_control_state FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON device_app_control_state
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON
  policy_template_app_control,
  app_control_allow_list,
  app_control_audit_events,
  device_app_control_state
TO ruru_app;

COMMIT;