-- SPDX-License-Identifier: AGPL-3.0-only
-- Fix: web filtering tables did not match the server code (live install returned 500 on Web filtering).
-- The Go code reads and writes client_id and scope 'client'; migrations 0028 and 0029 only had tenant_id and scope 'tenant'.
-- A Client is a tenant, so client_id always equals tenant_id.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The migration owner is NOBYPASSRLS and these tables use FORCE ROW LEVEL SECURITY, so list the tenants for this transaction only (same pattern as 0063).
SELECT set_config('ruru.tenant_ids', COALESCE((SELECT string_agg(id::text, ',') FROM tenant_registry), ''), true);

-- web_policies
ALTER TABLE web_policies ADD COLUMN client_id uuid;
UPDATE web_policies SET client_id = tenant_id WHERE client_id IS NULL;
ALTER TABLE web_policies ALTER COLUMN client_id SET NOT NULL;
ALTER TABLE web_policies ADD CONSTRAINT web_policies_client_is_tenant CHECK (client_id = tenant_id);

ALTER TABLE web_policies DROP CONSTRAINT web_policies_scope_device_check;
ALTER TABLE web_policies DROP CONSTRAINT IF EXISTS web_policies_scope_check;
UPDATE web_policies SET scope = 'client' WHERE scope = 'tenant';
ALTER TABLE web_policies ADD CONSTRAINT web_policies_scope_check CHECK (scope IN ('client', 'device'));
ALTER TABLE web_policies ADD CONSTRAINT web_policies_scope_device_check CHECK (
    (scope = 'device' AND device_id IS NOT NULL) OR
    (scope = 'client' AND device_id IS NULL)
);

-- One policy per client, and one per device (null device_id is the client wide policy).
CREATE UNIQUE INDEX web_policies_one_per_scope
    ON web_policies (tenant_id, client_id, COALESCE(device_id, '00000000-0000-0000-0000-000000000000'::uuid));

-- web_access_requests
ALTER TABLE web_access_requests ADD COLUMN client_id uuid;
UPDATE web_access_requests SET client_id = tenant_id WHERE client_id IS NULL;
ALTER TABLE web_access_requests ALTER COLUMN client_id SET NOT NULL;
ALTER TABLE web_access_requests ADD CONSTRAINT web_access_requests_client_is_tenant CHECK (client_id = tenant_id);

ALTER TABLE web_access_requests DROP CONSTRAINT IF EXISTS web_access_requests_scope_check;
UPDATE web_access_requests SET scope = 'client' WHERE scope = 'tenant';
ALTER TABLE web_access_requests ADD CONSTRAINT web_access_requests_scope_check CHECK (scope IN ('device', 'client'));

COMMIT;
