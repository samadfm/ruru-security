-- SPDX-License-Identifier: AGPL-3.0-only
-- B-064: Forward migration for columns added to existing migrations 0044 and 0047.
-- These columns were added by editing the original migration files in place.
-- Databases that applied 0044/0047 before those edits need this forward migration.
-- Run as ruru_owner after 0060.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. monthly_report_settings.cadence (added by editing 0044 in place)
ALTER TABLE monthly_report_settings
  ADD COLUMN IF NOT EXISTS cadence text NOT NULL DEFAULT 'monthly' CHECK (cadence IN ('monthly', 'weekly'));

-- 2. monthly_report_snapshots.interim and updated UNIQUE constraint (added by editing 0044 in place)
ALTER TABLE monthly_report_snapshots
  ADD COLUMN IF NOT EXISTS interim boolean NOT NULL DEFAULT false;

-- The UNIQUE constraint in 0044 already includes interim, but if it was created before
-- the edit, we need to drop the old one and add the new one.
DO $$
BEGIN
  -- Check if the old constraint (without interim) exists
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'monthly_report_snapshots_tenant_id_period_start_period_end_detail_level_key'
  ) THEN
    ALTER TABLE monthly_report_snapshots
      DROP CONSTRAINT monthly_report_snapshots_tenant_id_period_start_period_end_detail_level_key;
  END IF;
  -- Check if the new constraint (with interim) exists
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'monthly_report_snapshots_tenant_id_period_start_period_end_detail_level_interim_key'
  ) THEN
    ALTER TABLE monthly_report_snapshots
      ADD CONSTRAINT monthly_report_snapshots_tenant_id_period_start_period_end_detail_level_interim_key
      UNIQUE (tenant_id, period_start, period_end, detail_level, interim);
  END IF;
END $$;

-- 3. client_domains.next_check_at and check_interval (added by editing 0047 in place)
ALTER TABLE client_domains
  ADD COLUMN IF NOT EXISTS next_check_at timestamptz;

ALTER TABLE client_domains
  ADD COLUMN IF NOT EXISTS check_interval text NOT NULL DEFAULT 'daily' CHECK (check_interval IN ('daily', 'weekly'));

-- 4. Index for next_check_at scheduling
CREATE INDEX IF NOT EXISTS client_domains_next_check_idx
  ON client_domains (tenant_id, next_check_at)
  WHERE next_check_at IS NOT NULL;

GRANT SELECT, INSERT, UPDATE, DELETE ON
  monthly_report_settings,
  monthly_report_snapshots,
  client_domains
TO ruru_app;

COMMIT;