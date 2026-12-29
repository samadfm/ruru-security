-- SPDX-License-Identifier: AGPL-3.0-only
-- B-063 Home sign up, onboarding, privacy and retention
-- Run as ruru_owner after 0041.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Consent records: track when a family owner accepts terms/privacy policy versions.
CREATE TABLE consent_records (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  admin_id      uuid REFERENCES admins(id) ON DELETE SET NULL,
  version       text NOT NULL,              -- e.g. 'privacy-2026-12-01', 'terms-2026-12-01'
  kind          text NOT NULL CHECK (kind IN ('privacy', 'terms', 'marketing', 'dpa')),
  accepted_at   timestamptz NOT NULL DEFAULT now(),
  ip_address    inet,
  user_agent    text
);

CREATE INDEX consent_records_tenant_version_idx
  ON consent_records (tenant_id, kind, version);

ALTER TABLE consent_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_records FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON consent_records
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT ON consent_records TO ruru_app;

-- 2. Kids profiles: per Windows user web filtering rules for Home edition.
CREATE TABLE kids_profiles (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id       uuid NOT NULL,            -- references devices(id), no FK to allow soft delete
  windows_user    text NOT NULL CHECK (length(windows_user) <= 256),
  display_name    text NOT NULL CHECK (length(display_name) <= 128),
  birth_year      int CHECK (birth_year >= 1900 AND birth_year <= EXTRACT(year FROM now())),
  web_policy_mode text NOT NULL DEFAULT 'block' CHECK (web_policy_mode IN ('off', 'audit', 'block')),
  block_categories text[] NOT NULL DEFAULT '{}',  -- e.g. 'adult', 'gambling', 'social_media'
  allow_list      text[] NOT NULL DEFAULT '{}',
  block_list      text[] NOT NULL DEFAULT '{}',
  safe_search     boolean NOT NULL DEFAULT true,
  youtube_restrict boolean NOT NULL DEFAULT true,
  created_by      uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, device_id, windows_user)
);

CREATE INDEX kids_profiles_tenant_device_idx
  ON kids_profiles (tenant_id, device_id);

ALTER TABLE kids_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE kids_profiles FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON kids_profiles
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON kids_profiles TO ruru_app;

-- 3. Data export requests: track export-all-data requests by family owner.
CREATE TABLE data_export_requests (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  requested_by    uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ready', 'downloaded', 'expired', 'failed')),
  download_token  text,                     -- single-use token for download
  download_token_hash bytea,                -- SHA-256 of download_token
  expires_at      timestamptz NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  completed_at    timestamptz,
  file_size_bytes bigint
);

CREATE INDEX data_export_requests_tenant_idx
  ON data_export_requests (tenant_id, created_at DESC);

ALTER TABLE data_export_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE data_export_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON data_export_requests
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE ON data_export_requests TO ruru_app;

-- 4. Account deletion requests: track delete-account requests with 30-day grace period.
CREATE TABLE account_deletion_requests (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  requested_by      uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  status            text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirmed', 'processing', 'completed', 'cancelled')),
  confirmation_token text,                    -- single-use token for email confirmation
  confirmation_token_hash bytea,             -- SHA-256 of confirmation_token
  scheduled_erasure_at timestamptz NOT NULL, -- 30 days from confirmation
  cancelled_at      timestamptz,
  completed_at      timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX account_deletion_requests_tenant_idx
  ON account_deletion_requests (tenant_id, created_at DESC);

ALTER TABLE account_deletion_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_deletion_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON account_deletion_requests
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE ON account_deletion_requests TO ruru_app;

-- 5. Web block events retention: auto-delete after 30 days (already covered by data map).
-- The web_blocks table from B-036/B-043 already exists. Add a cleanup function.

-- 6. Retention job tracking: record when scheduled retention jobs run.
CREATE TABLE retention_job_runs (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  job_name      text NOT NULL CHECK (job_name IN ('web_blocks_30d', 'deleted_accounts_30d', 'deleted_accounts_backups_90d')),
  started_at    timestamptz NOT NULL DEFAULT now(),
  completed_at  timestamptz,
  rows_affected bigint NOT NULL DEFAULT 0,
  status        text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed')),
  error_message text
);

CREATE INDEX retention_job_runs_name_idx
  ON retention_job_runs (job_name, started_at DESC);

-- Installation-scoped, MSP admin only
ALTER TABLE retention_job_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE retention_job_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY msp_only ON retention_job_runs
  USING (current_setting('ruru.installation_admin', true) = 'on')
  WITH CHECK (current_setting('ruru.installation_admin', true) = 'on');

GRANT SELECT, INSERT, UPDATE ON retention_job_runs TO ruru_app;

-- 7. Function to clean up web block events older than 30 days (for kids profiles only).
CREATE OR REPLACE FUNCTION ruru_cleanup_web_blocks_30d()
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  deleted_count bigint;
BEGIN
  -- web_access_requests from B-036/B-043 are already scoped to kids profiles via web policy
  -- Delete acknowledged/declined/expired requests older than 30 days
  DELETE FROM web_access_requests
  WHERE status IN ('approved', 'declined', 'expired')
    AND created_at < now() - interval '30 days'
    AND tenant_id IN (SELECT id FROM tenants WHERE edition = 'home');
  GET DIAGNOSTICS deleted_count = ROW_COUNT;
  RETURN deleted_count;
END $$;

REVOKE ALL ON FUNCTION ruru_cleanup_web_blocks_30d() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_cleanup_web_blocks_30d() TO ruru_app;

-- 8. Function to process confirmed account deletions (30-day grace period elapsed).
CREATE OR REPLACE FUNCTION ruru_process_account_deletions_30d()
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  rec record;
  deleted_count bigint := 0;
BEGIN
  FOR rec IN
    SELECT id, tenant_id FROM account_deletion_requests
    WHERE status = 'confirmed'
      AND scheduled_erasure_at <= now()
  LOOP
    -- Mark tenant and all its data for deletion
    -- This is a soft delete; hard erasure happens in ruru_erase_deleted_accounts_90d
    UPDATE tenants SET licence_status = 'cancelled' WHERE id = rec.tenant_id;
    UPDATE account_deletion_requests
      SET status = 'processing', completed_at = now()
      WHERE id = rec.id;
    deleted_count := deleted_count + 1;
  END LOOP;
  RETURN deleted_count;
END $$;

REVOKE ALL ON FUNCTION ruru_process_account_deletions_30d() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_process_account_deletions_30d() TO ruru_app;

-- 9. Function to erase cancelled Home edition tenants from backups (90 days after deletion).
-- This is a placeholder for the actual backup erasure logic which would be external.
CREATE OR REPLACE FUNCTION ruru_erase_deleted_accounts_backups_90d()
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  erased_count bigint := 0;
BEGIN
  -- Find tenants cancelled more than 90 days ago
  -- In practice this would trigger external backup deletion
  -- For now we just mark them as fully erased
  UPDATE account_deletion_requests
    SET status = 'completed', completed_at = now()
    WHERE status = 'processing'
      AND completed_at < now() - interval '90 days';
  GET DIAGNOSTICS erased_count = ROW_COUNT;
  RETURN erased_count;
END $$;

REVOKE ALL ON FUNCTION ruru_erase_deleted_accounts_backups_90d() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_erase_deleted_accounts_backups_90d() TO ruru_app;

-- 10. Function to record a retention job run.
CREATE OR REPLACE FUNCTION ruru_record_retention_job_run(
  p_job_name text,
  p_rows_affected bigint DEFAULT 0,
  p_status text DEFAULT 'completed',
  p_error_message text DEFAULT NULL
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  run_id uuid;
BEGIN
  INSERT INTO retention_job_runs (job_name, completed_at, rows_affected, status, error_message)
  VALUES (p_job_name, now(), p_rows_affected, p_status, p_error_message)
  RETURNING id INTO run_id;
  RETURN run_id;
END $$;

REVOKE ALL ON FUNCTION ruru_record_retention_job_run(text, bigint, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_record_retention_job_run(text, bigint, text, text) TO ruru_app;

-- 11. Add privacy settings columns to tenants (Home edition specific).
ALTER TABLE tenants
  ADD COLUMN privacy_data_collection jsonb NOT NULL DEFAULT '{}',  -- what data categories are collected
  ADD COLUMN privacy_data_sharing jsonb NOT NULL DEFAULT '{}',     -- third party sharing preferences
  ADD COLUMN privacy_retention_override jsonb NOT NULL DEFAULT '{}', -- custom retention (admin only)
  ADD COLUMN last_privacy_review_at timestamptz;                   -- when owner last reviewed settings

-- 12. Add trigger to update kids_profiles.updated_at
CREATE OR REPLACE FUNCTION ruru_update_kids_profile_updated_at()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END $$;

REVOKE ALL ON FUNCTION ruru_update_kids_profile_updated_at() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_update_kids_profile_updated_at() TO ruru_app;

DROP TRIGGER IF EXISTS update_kids_profile_updated_at ON kids_profiles;
CREATE TRIGGER update_kids_profile_updated_at
  BEFORE UPDATE ON kids_profiles
  FOR EACH ROW EXECUTE FUNCTION ruru_update_kids_profile_updated_at();

COMMIT;