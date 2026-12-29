-- SPDX-License-Identifier: AGPL-3.0-only
-- B-045: Short-lived install codes bound to an enrollment token (MSG-0186).
-- Only the SHA-256 hash of the 12-character Crockford Base32 code is stored.
-- Each redemption atomically consumes 1 use of the parent enrollment_tokens row
-- and mints a short-lived single-use enrollment token, so 1 RuruSetup.exe works
-- for up to max_uses PCs and dies immediately if the token is revoked, expired,
-- or exhausted.

BEGIN;

ALTER TABLE enrollment_tokens
  ADD CONSTRAINT enrollment_tokens_id_tenant_key UNIQUE (id, tenant_id);

CREATE TABLE install_short_codes (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  token_id    uuid NOT NULL,
  code_hash   bytea NOT NULL UNIQUE,
  kind        text NOT NULL CHECK (kind IN ('windows', 'linux')),
  expires_at  timestamptz NOT NULL,
  created_by  uuid REFERENCES admins(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (token_id, tenant_id) REFERENCES enrollment_tokens (id, tenant_id) ON DELETE CASCADE
);

CREATE INDEX install_short_codes_tenant_expires
  ON install_short_codes (tenant_id, expires_at DESC);

ALTER TABLE install_short_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE install_short_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON install_short_codes
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON install_short_codes TO ruru_app;

COMMIT;
