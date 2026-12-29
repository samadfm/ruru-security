-- SPDX-License-Identifier: AGPL-3.0-only
-- Add missing client_id column to vault_headers (pgstore.go inserts and selects
-- client_id on vault_headers, while migration 0032 only created tenant_id_shared).

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The migration owner is NOBYPASSRLS and vault_headers uses FORCE ROW LEVEL SECURITY, so list the tenants for this transaction only (same pattern as 0063).
SELECT set_config('ruru.tenant_ids', COALESCE((SELECT string_agg(id::text, ',') FROM tenant_registry), ''), true);

ALTER TABLE vault_headers
  ADD COLUMN IF NOT EXISTS client_id uuid REFERENCES tenants(id) ON DELETE CASCADE;

UPDATE vault_headers
   SET client_id = tenant_id_shared
 WHERE client_id IS NULL
   AND tenant_id_shared IS NOT NULL;

COMMIT;