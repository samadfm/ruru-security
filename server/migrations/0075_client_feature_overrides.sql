-- SPDX-License-Identifier: AGPL-3.0-only
-- Per Client feature switches. The installation flags (feature_flags) say which
-- preview features are offered. A Client admin can then switch a feature off or on
-- for their own Client. No row means the Client follows the installation default.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE client_feature_overrides (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  flag       text NOT NULL,
  enabled    boolean NOT NULL,
  updated_by uuid REFERENCES admins(id) ON DELETE SET NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  created_at  timestamptz NOT NULL DEFAULT now(),
  created_by  uuid REFERENCES admins(id) ON DELETE SET NULL,
  previous    boolean,
  reason      text CHECK (reason IS NULL OR char_length(reason) <= 256),
  PRIMARY KEY (tenant_id, flag)
);

CREATE INDEX client_feature_overrides_flag_idx ON client_feature_overrides (flag, tenant_id);

ALTER TABLE client_feature_overrides ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_feature_overrides FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_feature_overrides
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON client_feature_overrides TO ruru_app;

COMMIT;