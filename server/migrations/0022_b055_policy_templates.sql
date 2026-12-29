-- SPDX-License-Identifier: AGPL-3.0-only
-- B-055: Policy templates with versions, per-Client assignment, device override,
-- and signed policy delivery. FORCE ROW LEVEL SECURITY on all tenant tables.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Policy templates owned by the installation (MSP). Built-in templates are read-only.
CREATE TABLE policy_templates (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name            text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  description     text NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
  is_builtin      boolean NOT NULL DEFAULT false,
  created_by      uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX policy_templates_tenant_lower_name
  ON policy_templates (tenant_id, lower(btrim(name)))
  WHERE NOT is_builtin;

ALTER TABLE policy_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_templates FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON policy_templates
  USING (tenant_id = ANY (ruru_tenants()) OR is_builtin)
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Policy template versions. Every change creates a new version with a diff.
CREATE TABLE policy_template_versions (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  template_id         uuid NOT NULL REFERENCES policy_templates(id) ON DELETE CASCADE,
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  version             bigint NOT NULL CHECK (version >= 1),
  settings_json       jsonb NOT NULL,
  diff_json           jsonb NOT NULL DEFAULT '{}'::jsonb,
  change_summary      text NOT NULL DEFAULT '' CHECK (char_length(change_summary) <= 500),
  created_by          uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (template_id, version)
);

CREATE INDEX policy_template_versions_template_version
  ON policy_template_versions (template_id, version DESC);

ALTER TABLE policy_template_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_template_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON policy_template_versions
  USING (tenant_id = ANY (ruru_tenants()) OR template_id IN (SELECT id FROM policy_templates WHERE is_builtin))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Tenant policy assignment: each tenant has one template (effective for all devices unless overridden).
CREATE TABLE tenant_policy_assignment (
  tenant_id      uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  template_id    uuid NOT NULL REFERENCES policy_templates(id) ON DELETE RESTRICT,
  template_version bigint NOT NULL DEFAULT 1 CHECK (template_version >= 1),
  assigned_by    uuid REFERENCES admins(id) ON DELETE SET NULL,
  assigned_at    timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE tenant_policy_assignment ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_policy_assignment FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON tenant_policy_assignment
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Device policy override: a single device may use a different template.
CREATE TABLE device_policy_override (
  device_id       uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  template_id     uuid NOT NULL REFERENCES policy_templates(id) ON DELETE RESTRICT,
  template_version bigint NOT NULL DEFAULT 1 CHECK (template_version >= 1),
  assigned_by     uuid REFERENCES admins(id) ON DELETE SET NULL,
  assigned_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, device_id)
);

ALTER TABLE device_policy_override ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_policy_override FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON device_policy_override
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Audit entries for policy template changes are handled by the existing audit chain.
-- The application layer will call AppendAudit.

GRANT SELECT, INSERT, UPDATE, DELETE ON
  policy_templates,
  policy_template_versions,
  tenant_policy_assignment,
  device_policy_override
TO ruru_app;

-- Seed built-in templates (read-only, same UUIDs across installations for portability).
-- These are inserted by the application on first run, not in this migration.
-- UUIDs are fixed:
-- Ruru Recommended:     11111111-1111-4111-8111-111111111111
-- Ruru Strict:          22222222-2222-4222-8222-222222222222
-- Monitor only:         33333333-3333-4333-8333-333333333333

COMMIT;