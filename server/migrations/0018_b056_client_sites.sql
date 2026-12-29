-- SPDX-License-Identifier: AGPL-3.0-only
-- B-056 Item 2: Sites per Client with FORCE ROW LEVEL SECURITY,
-- and nullable site_id on devices with a same-tenant composite FK (ON DELETE RESTRICT).

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE client_sites (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name       text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX client_sites_tenant_lower_name
  ON client_sites (tenant_id, lower(btrim(name)));

ALTER TABLE client_sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_sites FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_sites
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON client_sites TO ruru_app;

ALTER TABLE devices
  ADD COLUMN site_id uuid;

ALTER TABLE devices
  ADD CONSTRAINT devices_same_tenant_site_fk
  FOREIGN KEY (tenant_id, site_id)
  REFERENCES client_sites (tenant_id, id)
  ON DELETE RESTRICT;

CREATE INDEX devices_tenant_site_idx
  ON devices (tenant_id, site_id)
  WHERE site_id IS NOT NULL;

COMMIT;
