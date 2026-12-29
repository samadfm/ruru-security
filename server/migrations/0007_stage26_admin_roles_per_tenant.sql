-- SPDX-License-Identifier: AGPL-3.0-only
-- Stage 2.6 (MSG-0125): Per-membership Client roles in admin_roles so an admin
-- holds distinct roles per Client (never elevating across Clients on invite merge),
-- admins.role holds installation-wide roles only (owner, msp_admin, or none), and
-- admins.oidc_subject_key pins each account to its exact (provider|issuer|subject).
-- Run as ruru_owner after 0006.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Extend admin_roles role constraint to cover all Client-scoped roles.
ALTER TABLE admin_roles DROP CONSTRAINT IF EXISTS admin_roles_role_check;
ALTER TABLE admin_roles
  ADD CONSTRAINT admin_roles_role_check
  CHECK (role IN ('client_admin','analyst','viewer','escalation_partner'));

-- 2. Allow installation-wide role 'none' on admins (client memberships live in admin_roles).
ALTER TABLE admins DROP CONSTRAINT IF EXISTS admins_role_check;
ALTER TABLE admins
  ADD CONSTRAINT admins_role_check
  CHECK (role IN ('owner','msp_admin','none','client_admin','analyst','viewer','escalation_partner'));

-- 3. Bind exact OIDC subject key (provider|issuer|subject) to an admin account.
ALTER TABLE admins
  ADD COLUMN IF NOT EXISTS oidc_subject_key text UNIQUE CHECK (oidc_subject_key IS NULL OR length(oidc_subject_key) BETWEEN 3 AND 512);

-- 4. Backfill existing Client-scoped admins into admin_roles and clear installation role to 'none'.
INSERT INTO admin_roles (admin_id, tenant_id, role)
SELECT a.id, tid::uuid, a.role
  FROM admins a, unnest(a.tenant_ids) AS tid
 WHERE a.role IN ('client_admin','analyst','viewer','escalation_partner')
ON CONFLICT (admin_id, tenant_id) DO NOTHING;

UPDATE admins
   SET role = 'none'
 WHERE role IN ('client_admin','analyst','viewer','escalation_partner');

-- 5. Keep FORCE ROW LEVEL SECURITY on admin_roles while allowing installation auth
--    transactions (ruru.installation_admin = 'on') to read/write memberships cleanly.
DROP POLICY IF EXISTS tenant_isolation ON admin_roles;
CREATE POLICY tenant_isolation ON admin_roles
  USING (tenant_id = ANY (ruru_tenants()) OR current_setting('ruru.installation_admin', true) = 'on')
  WITH CHECK (tenant_id = ANY (ruru_tenants()) OR current_setting('ruru.installation_admin', true) = 'on');

COMMIT;
