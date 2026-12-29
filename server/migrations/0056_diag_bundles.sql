-- SPDX-License-Identifier: AGPL-3.0-only
-- B-059: Diagnostic bundles for agent and server support.
-- Tenant-scoped table for agent diagnostic bundles with FORCE ROW LEVEL SECURITY.

BEGIN;

CREATE TABLE diag_bundles (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id       uuid NOT NULL,
  bundle_data     bytea NOT NULL,
  uploaded_at     timestamptz NOT NULL DEFAULT now(),
  bundle_type     text NOT NULL DEFAULT 'agent' CHECK (bundle_type IN ('agent', 'server')),
  original_size   int NOT NULL DEFAULT 0,
  stored_size     int NOT NULL DEFAULT 0,
  CONSTRAINT diag_bundles_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT diag_bundles_bundle_data_size_check
    CHECK (octet_length(bundle_data) <= 10485760),
  CONSTRAINT diag_bundles_original_size_check
    CHECK (original_size >= 0),
  CONSTRAINT diag_bundles_stored_size_check
    CHECK (stored_size >= 0)
);

CREATE INDEX diag_bundles_tenant_device ON diag_bundles (tenant_id, device_id, uploaded_at DESC);

ALTER TABLE diag_bundles ENABLE ROW LEVEL SECURITY;
ALTER TABLE diag_bundles FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON diag_bundles
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT ON diag_bundles TO ruru_app;

COMMIT;