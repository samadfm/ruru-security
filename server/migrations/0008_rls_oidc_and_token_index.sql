-- SPDX-License-Identifier: AGPL-3.0-only
-- Enforce ENABLE + FORCE ROW LEVEL SECURITY on every remaining table carrying
-- tenant_id or client_id (oidc_providers and enrollment_token_index) so the
-- pg_catalog RLS invariant holds with zero exceptions (Sprint 3 Session C).

BEGIN;

ALTER TABLE oidc_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_providers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS oidc_providers_isolation ON oidc_providers;
CREATE POLICY oidc_providers_isolation ON oidc_providers
  USING (
    tenant_id = ANY (ruru_tenants())
    OR (tenant_id IS NULL AND current_setting('ruru.installation_admin', true) = 'on')
  )
  WITH CHECK (
    tenant_id = ANY (ruru_tenants())
    OR (tenant_id IS NULL AND current_setting('ruru.installation_admin', true) = 'on')
  );

ALTER TABLE enrollment_token_index ENABLE ROW LEVEL SECURITY;
ALTER TABLE enrollment_token_index FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS enrollment_token_index_owner_only ON enrollment_token_index;
CREATE POLICY enrollment_token_index_owner_only ON enrollment_token_index
  USING (current_user = 'ruru_owner')
  WITH CHECK (current_user = 'ruru_owner');

COMMIT;
