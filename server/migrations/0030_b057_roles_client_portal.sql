-- SPDX-License-Identifier: AGPL-3.0-only
-- B-057: MSP and Client roles, Client portal sign-in, and permission matrix.
-- Adds 3 new roles (technician, msp_read_only, client_read_only),
-- adds short_name for Client portal URL /c/<short_name>,
-- enforces client_mps_notes never readable by Client roles at DB level.
-- Run as ruru_owner after 0029.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Add short_name to tenants for Client portal URL /c/<short_name>.
-- Unique, lowercase, alphanumeric + hyphen, 3-63 chars (DNS label compatible).
-- Use partial unique index to allow multiple NULLs and avoid conflict with existing rows.
ALTER TABLE tenants
  ADD COLUMN IF NOT EXISTS short_name text
    CHECK (short_name IS NULL OR short_name ~ '^[a-z0-9]([a-z0-9-]{1,61}[a-z0-9])?$');

CREATE UNIQUE INDEX IF NOT EXISTS tenants_short_name_unique
  ON tenants (short_name) WHERE short_name IS NOT NULL;

-- 2. Extend admin_roles role constraint to cover all Client-scoped roles.
-- MSP-scoped roles (technician, msp_read_only) live on admins.role (installation-wide).
-- Client-scoped roles (client_admin, client_read_only) live in admin_roles.
ALTER TABLE admin_roles DROP CONSTRAINT IF EXISTS admin_roles_role_check;
ALTER TABLE admin_roles
  ADD CONSTRAINT admin_roles_role_check
  CHECK (role IN ('client_admin','analyst','viewer','escalation_partner','client_read_only'));

-- 3. Extend admins.role constraint to include new installation-wide roles.
-- Client-scoped roles (client_admin, analyst, viewer, escalation_partner, client_read_only)
-- live in admin_roles table, not in admins.role.
ALTER TABLE admins DROP CONSTRAINT IF EXISTS admins_role_check;
ALTER TABLE admins
  ADD CONSTRAINT admins_role_check
  CHECK (role IN ('owner','msp_admin','none','technician','msp_read_only'));

-- 4. Extend admin_invites role constraint for new roles.
ALTER TABLE admin_invites DROP CONSTRAINT IF EXISTS admin_invites_role_check;
ALTER TABLE admin_invites
  ADD CONSTRAINT admin_invites_role_check
  CHECK (role IN ('msp_admin','technician','msp_read_only','client_admin','analyst','viewer','escalation_partner','client_read_only'));

-- 5. Enforce client_msp_notes never readable by Client roles at DB level.
-- Client roles only see their tenant_id via ruru_tenants(). The MSP notes table
-- uses the same tenant_isolation policy. But we add an extra CHECK that
-- prevents insertion when the current session holds only Client-scoped roles.
-- This is enforced in the HTTP layer (RequireMSPScope) and here as a safety net.
-- We create a helper function to detect MSP scope from the session.
CREATE OR REPLACE FUNCTION ruru_is_msp_scope() RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT COALESCE(
    current_setting('ruru.msp_scope', true) = 'on',
    false
  );
$$;

-- Re-create the client_msp_notes policy to also require MSP scope for SELECT.
-- Installation admins (owner, msp_admin, technician, msp_read_only) have MSP scope.
-- Client admins/read_only do NOT have MSP scope.
DROP POLICY IF EXISTS ruru_tenant_isolation ON client_msp_notes;
CREATE POLICY ruru_tenant_isolation ON client_msp_notes
  USING (tenant_id = ANY (ruru_tenants()) AND ruru_is_msp_scope())
  WITH CHECK (tenant_id = ANY (ruru_tenants()) AND ruru_is_msp_scope());

COMMIT;