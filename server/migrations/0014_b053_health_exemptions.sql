-- SPDX-License-Identifier: AGPL-3.0-only
-- B-053 Item 1: Time-bounded health risk exemptions per rule and Client or device.
-- Permanent ignore is prohibited by schema constraints (max 90 days, reason >= 20 chars).
-- Enforces FORCE ROW LEVEL SECURITY by tenant_id.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE health_exemptions (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id            uuid REFERENCES devices(id) ON DELETE CASCADE,
  rule_id              text NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 64),
  reason               text NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 20 AND 1000),
  compensating_control text NOT NULL DEFAULT '' CHECK (char_length(compensating_control) <= 1000),
  created_by           text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 254),
  created_by_id        uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  expires_at           timestamptz NOT NULL
                         CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days' + interval '5 minutes'),
  revoked_at           timestamptz,
  revoked_by           text NOT NULL DEFAULT '' CHECK (length(revoked_by) <= 254)
);

CREATE INDEX health_exemptions_tenant_active
  ON health_exemptions (tenant_id, rule_id, expires_at)
  WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX health_exemptions_unique_live
  ON health_exemptions (tenant_id, COALESCE(device_id, '00000000-0000-0000-0000-000000000000'::uuid), rule_id)
  WHERE revoked_at IS NULL;

ALTER TABLE health_exemptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE health_exemptions FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON health_exemptions
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON health_exemptions TO ruru_app;

COMMIT;
