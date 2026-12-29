-- SPDX-License-Identifier: AGPL-3.0-only
-- Stage 2 schema extensions:
--   1. Add scoped escalation_partner role (MSG-0114) to admins and admin_invites.
--   2. Add encrypted TOTP authenticator support to admin_mfa (W2.a / B6).
--   3. Add tenant-scoped device_score_history with FORCE ROW LEVEL SECURITY (B13).
--   4. Add oidc_providers for MSP and per-Client OpenID Connect SSO (1.6-1.8).
-- Run as ruru_owner after 0005.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Expand allowed roles to include escalation_partner.
ALTER TABLE admins DROP CONSTRAINT IF EXISTS admins_role_check;
ALTER TABLE admins
  ADD CONSTRAINT admins_role_check
  CHECK (role IN ('owner','msp_admin','client_admin','analyst','viewer','escalation_partner'));

ALTER TABLE admin_invites DROP CONSTRAINT IF EXISTS admin_invites_role_check;
ALTER TABLE admin_invites
  ADD CONSTRAINT admin_invites_role_check
  CHECK (role IN ('msp_admin','client_admin','analyst','viewer','escalation_partner'));

-- 2. Encrypted TOTP secrets + last-used 30s time-step replay prevention on admin_mfa.
ALTER TABLE admin_mfa DROP CONSTRAINT IF EXISTS admin_mfa_kind_check;
ALTER TABLE admin_mfa
  ADD CONSTRAINT admin_mfa_kind_check
  CHECK (kind IN ('webauthn','totp'));
ALTER TABLE admin_mfa
  ADD COLUMN IF NOT EXISTS totp_secret_enc bytea,
  ADD COLUMN IF NOT EXISTS totp_last_step  bigint NOT NULL DEFAULT 0 CHECK (totp_last_step >= 0);

-- 3. Per-device security posture score history (strictly tenant-isolated via RLS).
CREATE TABLE IF NOT EXISTS device_score_history (
  id          bigserial   PRIMARY KEY,
  tenant_id   uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id   uuid        NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  score       smallint    NOT NULL CHECK (score BETWEEN 0 AND 100),
  online      boolean     NOT NULL DEFAULT true,
  recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS device_score_history_tenant_time_idx
  ON device_score_history (tenant_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS device_score_history_device_time_idx
  ON device_score_history (device_id, recorded_at DESC);

ALTER TABLE device_score_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_score_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ruru_tenant_isolation ON device_score_history;
CREATE POLICY ruru_tenant_isolation ON device_score_history
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));
GRANT SELECT, INSERT, DELETE ON device_score_history TO ruru_app;
GRANT USAGE, SELECT ON SEQUENCE device_score_history_id_seq TO ruru_app;

-- 4. OIDC SSO provider configuration (tenant_id NULL = MSP staff SSO; non-NULL = Client SSO).
CREATE TABLE IF NOT EXISTS oidc_providers (
  id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         uuid        REFERENCES tenants(id) ON DELETE CASCADE,
  name              text        NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  issuer_url        text        NOT NULL CHECK (issuer_url LIKE 'https://%' AND length(issuer_url) <= 512),
  client_id         text        NOT NULL CHECK (length(client_id) BETWEEN 1 AND 256),
  client_secret_enc bytea,
  scopes            text        NOT NULL DEFAULT 'openid email profile',
  enabled           boolean     NOT NULL DEFAULT true,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS oidc_providers_tenant_idx ON oidc_providers (tenant_id);
GRANT SELECT, INSERT, UPDATE, DELETE ON oidc_providers TO ruru_app;

COMMIT;
