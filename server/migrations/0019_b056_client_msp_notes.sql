-- SPDX-License-Identifier: AGPL-3.0-only
-- B-056 Item 3: Separate MSP-only internal notes table per Client.
-- Never stored on tenants and never returned by Client endpoints; Client roles are
-- blocked at both the Store and HTTP layers. Enforces FORCE ROW LEVEL SECURITY.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE client_msp_notes (
  tenant_id  uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  notes      text NOT NULL DEFAULT '' CHECK (char_length(notes) <= 10000),
  updated_by text NOT NULL DEFAULT '' CHECK (char_length(updated_by) <= 254),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE client_msp_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_msp_notes FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_msp_notes
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON client_msp_notes TO ruru_app;

COMMIT;
