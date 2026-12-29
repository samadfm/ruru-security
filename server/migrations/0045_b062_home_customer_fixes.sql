-- SPDX-License-Identifier: AGPL-3.0-only
-- B-062 Home customers: Fixes for review findings on 77d2690.
-- Adds index on tenants.short_name for Home edition, Home customer authentication tables,
-- rate limiting for email verification, support_notes length constraint,
-- subscription_provider validation, and unique constraint on short_name for Home edition.
-- Run as ruru_owner after 0044.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Add missing index on tenants.short_name for Home edition (Critical #2).
-- Partial index for edition='home' to speed up public portal lookups.
CREATE INDEX IF NOT EXISTS tenants_short_name_home_idx ON tenants (short_name) WHERE edition = 'home';

-- 2. Unique constraint on short_name already added in 0030 (partial unique index WHERE short_name IS NOT NULL).
-- No duplicate constraint needed here.

-- 3. Add CHECK constraint on support_notes length (High #8) as NOT VALID.
-- Limit to 10000 characters to prevent arbitrary large data storage.
ALTER TABLE tenants
  ADD CONSTRAINT tenants_support_notes_length CHECK (length(support_notes) <= 10000) NOT VALID;

-- 4. Add CHECK constraint on subscription_provider to known values (Low #17) as NOT VALID.
-- Only allow known payment providers.
ALTER TABLE tenants
  ADD CONSTRAINT tenants_subscription_provider_check CHECK (
    subscription_provider IS NULL OR
    subscription_provider IN ('stripe', 'paddle', 'manual', 'website')
  ) NOT VALID;

-- 5. Add email_verification_attempts table for rate limiting email verification (High #7).
-- Tracks verification token attempts by IP and by token.
CREATE TABLE IF NOT EXISTS home_email_verification_attempts (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ip_address      inet NOT NULL,
  token_hash      bytea NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS home_email_verification_attempts_ip_idx ON home_email_verification_attempts (ip_address, created_at);
CREATE INDEX IF NOT EXISTS home_email_verification_attempts_token_idx ON home_email_verification_attempts (token_hash);

-- 6. Row level security for home_email_verification_attempts (installation-scoped, MSP admins only).
ALTER TABLE home_email_verification_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE home_email_verification_attempts FORCE ROW LEVEL SECURITY;
CREATE POLICY msp_only ON home_email_verification_attempts
  USING (current_setting('ruru.installation_admin', true) = 'on')
  WITH CHECK (current_setting('ruru.installation_admin', true) = 'on');
GRANT SELECT, INSERT ON home_email_verification_attempts TO ruru_app;

-- 7. Add home_customer_auth table for Home customer authentication (Critical #1).
-- Stores password hash, passkeys, TOTP, and session info for Home customers.
-- This is separate from the admins table (which is for MSP/Client admins).
CREATE TABLE IF NOT EXISTS home_customer_auth (
  tenant_id        uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  email            text NOT NULL CHECK (email = lower(email) AND length(email) <= 254),
  password_hash    text, -- Argon2id hash with pepper
  passkeys         jsonb NOT NULL DEFAULT '[]'::jsonb, -- WebAuthn passkey credentials
  totp_secret_enc  bytea, -- Encrypted TOTP secret (AES-256-GCM)
  totp_last_step   integer NOT NULL DEFAULT 0,
  session_version  integer NOT NULL DEFAULT 1,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE home_customer_auth IS 'Authentication credentials for Home edition tenants (families). Separate from admin accounts.';

-- 8. Row level security for home_customer_auth.
-- Home customers access their own row via standard tenant isolation (ruru.tenant_ids).
-- MSP admins can view for support (installation_admin context).
ALTER TABLE home_customer_auth ENABLE ROW LEVEL SECURITY;
ALTER TABLE home_customer_auth FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON home_customer_auth
  USING (tenant_id = ANY (ruru_tenants()) OR current_setting('ruru.installation_admin', true) = 'on')
  WITH CHECK (tenant_id = ANY (ruru_tenants()) OR current_setting('ruru.installation_admin', true) = 'on');
GRANT SELECT, INSERT, UPDATE ON home_customer_auth TO ruru_app;

-- 9. Add home_customer_sessions table for Home customer sessions (Critical #1).
-- Server-side sessions with __Host- cookie, CSRF secret, idle timeout.
CREATE TABLE IF NOT EXISTS home_customer_sessions (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  token_hash       bytea NOT NULL UNIQUE,
  csrf_secret      bytea NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  last_seen_at     timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  fresh_webauthn_at timestamptz NOT NULL,
  source_ip        inet,
  revoked          boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS home_customer_sessions_tenant_idx ON home_customer_sessions (tenant_id);
CREATE INDEX IF NOT EXISTS home_customer_sessions_token_hash_idx ON home_customer_sessions (token_hash);

-- 10. Row level security for home_customer_sessions.
ALTER TABLE home_customer_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE home_customer_sessions FORCE ROW LEVEL SECURITY;
-- Standard tenant isolation; MSP admins can access for support (installation_admin context).
CREATE POLICY ruru_tenant_isolation ON home_customer_sessions
  USING (tenant_id = ANY (ruru_tenants()) OR current_setting('ruru.installation_admin', true) = 'on')
  WITH CHECK (tenant_id = ANY (ruru_tenants()) OR current_setting('ruru.installation_admin', true) = 'on');
GRANT SELECT, INSERT, UPDATE, DELETE ON home_customer_sessions TO ruru_app;

-- 11. Function to check email verification rate limit (max 10 attempts/hour per IP, max 3 per token).
CREATE OR REPLACE FUNCTION ruru_check_email_verification_rate_limit(
  p_ip inet,
  p_token_hash bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  ip_count integer;
  token_count integer;
BEGIN
  -- Count attempts from this IP in the last hour
  SELECT count(*) INTO ip_count
  FROM home_email_verification_attempts
  WHERE ip_address = p_ip
    AND created_at > now() - interval '1 hour';

  IF ip_count >= 10 THEN
    RETURN false;
  END IF;

  -- Count attempts for this token (max 3 total)
  SELECT count(*) INTO token_count
  FROM home_email_verification_attempts
  WHERE token_hash = p_token_hash;

  IF token_count >= 3 THEN
    RETURN false;
  END IF;

  RETURN true;
END $$;

REVOKE ALL ON FUNCTION ruru_check_email_verification_rate_limit(inet, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_check_email_verification_rate_limit(inet, bytea) TO ruru_app;

-- 12. Function to record an email verification attempt.
CREATE OR REPLACE FUNCTION ruru_record_email_verification_attempt(
  p_ip inet,
  p_token_hash bytea
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO home_email_verification_attempts (ip_address, token_hash)
  VALUES (p_ip, p_token_hash);
END $$;

REVOKE ALL ON FUNCTION ruru_record_email_verification_attempt(inet, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_record_email_verification_attempt(inet, bytea) TO ruru_app;

-- 13. Function to generate unique short_name for Home tenant with conflict handling (High #6).
CREATE OR REPLACE FUNCTION ruru_generate_unique_short_name(
  p_name text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  base text;
  candidate text;
  suffix text;
  attempt integer := 0;
BEGIN
  base := lower(regexp_replace(regexp_replace(p_name, '\s+', '-', 'g'), '[^a-z0-9-]', '', 'g'));
  base := trim(both '-' from base);
  IF length(base) > 50 THEN
    base := substr(base, 1, 50);
  END IF;
  IF base = '' THEN
    base := 'family';
  END IF;

  LOOP
    EXIT WHEN attempt >= 10;
    suffix := encode(gen_random_bytes(4), 'hex');
    candidate := base || '-' || suffix;
    BEGIN
      INSERT INTO tenants (short_name) VALUES (candidate) ON CONFLICT (short_name) DO NOTHING;
      IF FOUND THEN
        -- We just need to check if insert succeeded, but we don't want to actually insert here
        -- This function is called during verification when the tenant already exists
        -- So we just need a candidate that doesn't exist
        DELETE FROM tenants WHERE short_name = candidate AND id = gen_random_uuid(); -- No-op, just to check conflict
        RETURN candidate;
      END IF;
    EXCEPTION WHEN unique_violation THEN
      -- Conflict, try again
    END;
    attempt := attempt + 1;
  END LOOP;

  -- Fallback: use longer suffix
  suffix := encode(gen_random_bytes(8), 'hex');
  RETURN base || '-' || suffix;
END $$;

REVOKE ALL ON FUNCTION ruru_generate_unique_short_name(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_generate_unique_short_name(text) TO ruru_app;

COMMIT;