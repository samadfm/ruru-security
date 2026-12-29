-- SPDX-License-Identifier: AGPL-3.0-only
-- Fix: firewall tables did not match the server code (live Firewall page returned 500 and said Could not load firewall data).
-- The Go code reads and writes created_by as text (display name) and created_by_id as uuid; migration 0024 had created_by uuid only.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The migration owner is NOBYPASSRLS and these tables use FORCE ROW LEVEL SECURITY, so list the tenants for this transaction only (same pattern as 0063).
SELECT set_config('ruru.tenant_ids', COALESCE((SELECT string_agg(id::text, ',') FROM tenant_registry), ''), true);

ALTER TABLE firewall_rules ADD COLUMN created_by_id uuid REFERENCES admins(id) ON DELETE SET NULL;
UPDATE firewall_rules SET created_by_id = created_by;
ALTER TABLE firewall_rules ALTER COLUMN created_by DROP DEFAULT;
ALTER TABLE firewall_rules DROP CONSTRAINT IF EXISTS firewall_rules_created_by_fkey;
ALTER TABLE firewall_rules ALTER COLUMN created_by TYPE text USING COALESCE(created_by::text, '');
ALTER TABLE firewall_rules ALTER COLUMN created_by SET DEFAULT '';
ALTER TABLE firewall_rules ALTER COLUMN created_by SET NOT NULL;

ALTER TABLE firewall_profiles ADD COLUMN created_by_id uuid REFERENCES admins(id) ON DELETE SET NULL;
UPDATE firewall_profiles SET created_by_id = created_by;
ALTER TABLE firewall_profiles ALTER COLUMN created_by DROP DEFAULT;
ALTER TABLE firewall_profiles DROP CONSTRAINT IF EXISTS firewall_profiles_created_by_fkey;
ALTER TABLE firewall_profiles ALTER COLUMN created_by TYPE text USING COALESCE(created_by::text, '');
ALTER TABLE firewall_profiles ALTER COLUMN created_by SET DEFAULT '';
ALTER TABLE firewall_profiles ALTER COLUMN created_by SET NOT NULL;

COMMIT;