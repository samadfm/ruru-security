-- SPDX-License-Identifier: AGPL-3.0-only
-- Usage export per Client for MSP billing (per Client per month: protected devices peak/average, home/business type, features in use).
-- Run as ruru_owner after 0042.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Usage export snapshots: one row per Client per calendar month.
-- Captures protected device counts (peak and average), edition type, and features in use.
-- This data is used for MSP billing exports and PSA integrations (HaloPSA, ConnectWise, Autotask).
-- No payment or invoicing logic in the open source product.
CREATE TABLE usage_exports (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  period_year          int NOT NULL CHECK (period_year BETWEEN 2020 AND 2100),
  period_month         int NOT NULL CHECK (period_month BETWEEN 1 AND 12),
  -- Protected devices: peak (max concurrent online) and average over the month
  protected_devices_peak   int NOT NULL DEFAULT 0 CHECK (protected_devices_peak >= 0),
  protected_devices_avg    int NOT NULL DEFAULT 0 CHECK (protected_devices_avg >= 0),
  -- Edition type: 'home' or 'business'
  edition_type         text NOT NULL CHECK (edition_type IN ('home', 'business')),
  -- Features in use (module names that had at least one device with module enabled during the month)
  features_in_use      jsonb NOT NULL DEFAULT '[]'::jsonb,
  -- Total devices enrolled (for reference)
  total_devices        int NOT NULL DEFAULT 0 CHECK (total_devices >= 0),
  -- Computed at
  computed_at          timestamptz NOT NULL DEFAULT now(),
  -- Unique per tenant per month
  UNIQUE (tenant_id, period_year, period_month)
);

CREATE INDEX usage_exports_tenant_idx ON usage_exports (tenant_id, period_year DESC, period_month DESC);

ALTER TABLE usage_exports ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_exports FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON usage_exports
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON usage_exports TO ruru_app;

COMMIT;

