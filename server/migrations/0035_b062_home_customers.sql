-- SPDX-License-Identifier: AGPL-3.0-only
-- B-062 Home customers: support notes, licence tracking, and sign-up rate limiting for Home edition tenants.
-- Run as ruru_owner after 0034.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Add support_notes column to tenants for Home edition customer notes (visible to MSP admins in Home section).
ALTER TABLE tenants
  ADD COLUMN support_notes text;

-- 2. Add licence/subscription tracking for Home edition.
-- licence_status: 'trial', 'active', 'expired', 'cancelled'
-- licence_expires_at: when the current licence period ends
-- subscription_provider: 'stripe', 'paddle', 'manual', 'website' (for tracking sign-up source)
-- subscription_reference: external subscription ID from payment provider
ALTER TABLE tenants
  ADD COLUMN licence_status text NOT NULL DEFAULT 'trial'
    CHECK (licence_status IN ('trial', 'active', 'expired', 'cancelled')),
  ADD COLUMN licence_expires_at timestamptz,
  ADD COLUMN subscription_provider text,
  ADD COLUMN subscription_reference text;

-- 3. Add email verification tracking for Home customers who sign up from the website.
-- email_verified: whether the contact_email has been verified
-- email_verification_token: token sent via email for verification
-- email_verification_expires_at: when the verification token expires
-- email_verification_sent_at: when the last verification email was sent (for rate limiting)
ALTER TABLE tenants
  ADD COLUMN email_verified boolean NOT NULL DEFAULT false,
  ADD COLUMN email_verification_token text,
  ADD COLUMN email_verification_expires_at timestamptz,
  ADD COLUMN email_verification_sent_at timestamptz;

-- 4. Add sign-up rate limiting table (per IP address, per hour).
-- This prevents abuse of the public Home customer sign-up endpoint.
CREATE TABLE home_signup_attempts (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ip_address    inet NOT NULL,
  email         text NOT NULL CHECK (email = lower(email) AND length(email) <= 254),
  tenant_id     uuid REFERENCES tenants(id) ON DELETE SET NULL,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX home_signup_attempts_ip_hour_idx ON home_signup_attempts (ip_address, created_at);
CREATE INDEX home_signup_attempts_email_idx ON home_signup_attempts (email);

-- 5. Row level security for home_signup_attempts (installation-scoped, MSP admins only).
ALTER TABLE home_signup_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE home_signup_attempts FORCE ROW LEVEL SECURITY;
-- Only installation admins (MSP scope) can view sign-up attempts for monitoring.
CREATE POLICY msp_only ON home_signup_attempts
  USING (current_setting('ruru.installation_admin', true) = 'on')
  WITH CHECK (current_setting('ruru.installation_admin', true) = 'on');

-- 6. Grant to ruru_app (installation admin context only).
GRANT SELECT, INSERT ON home_signup_attempts TO ruru_app;

-- 7. Add index on tenants for filtering Home edition customers.
CREATE INDEX tenants_edition_idx ON tenants (edition) WHERE edition = 'home';

-- 8. Function to check Home sign-up rate limit (max 5 attempts per IP per hour, max 3 per email per day).
CREATE OR REPLACE FUNCTION ruru_check_home_signup_rate_limit(
  p_ip inet,
  p_email text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  ip_count integer;
  email_count integer;
BEGIN
  -- Count attempts from this IP in the last hour
  SELECT count(*) INTO ip_count
  FROM home_signup_attempts
  WHERE ip_address = p_ip
    AND created_at > now() - interval '1 hour';

  IF ip_count >= 5 THEN
    RETURN false;
  END IF;

  -- Count attempts for this email in the last 24 hours
  SELECT count(*) INTO email_count
  FROM home_signup_attempts
  WHERE email = lower(trim(p_email))
    AND created_at > now() - interval '24 hours';

  IF email_count >= 3 THEN
    RETURN false;
  END IF;

  RETURN true;
END $$;

REVOKE ALL ON FUNCTION ruru_check_home_signup_rate_limit(inet, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_check_home_signup_rate_limit(inet, text) TO ruru_app;

-- 9. Function to record a Home sign-up attempt.
CREATE OR REPLACE FUNCTION ruru_record_home_signup_attempt(
  p_ip inet,
  p_email text,
  p_tenant_id uuid DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO home_signup_attempts (ip_address, email, tenant_id)
  VALUES (p_ip, lower(trim(p_email)), p_tenant_id);
END $$;

REVOKE ALL ON FUNCTION ruru_record_home_signup_attempt(inet, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_record_home_signup_attempt(inet, text, uuid) TO ruru_app;

-- 10. Trigger to update email_verification_sent_at when a new verification token is set.
CREATE OR REPLACE FUNCTION ruru_update_verification_sent_at()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF NEW.email_verification_token IS DISTINCT FROM OLD.email_verification_token
     AND NEW.email_verification_token IS NOT NULL THEN
    NEW.email_verification_sent_at = now();
    NEW.email_verification_expires_at = now() + interval '24 hours';
  END IF;
  RETURN NEW;
END $$;

REVOKE ALL ON FUNCTION ruru_update_verification_sent_at() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_update_verification_sent_at() TO ruru_app;

DROP TRIGGER IF EXISTS update_verification_sent_at ON tenants;
CREATE TRIGGER update_verification_sent_at
  BEFORE UPDATE ON tenants
  FOR EACH ROW EXECUTE FUNCTION ruru_update_verification_sent_at();

COMMIT;