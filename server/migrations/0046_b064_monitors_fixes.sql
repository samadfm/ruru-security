-- SPDX-License-Identifier: AGPL-3.0-only
-- B-064 fixes: Add optimistic locking version columns and fix quiet hours constraint.
-- All tables enforce FORCE ROW LEVEL SECURITY with tenant_id.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Add version column to notification_channels for optimistic locking
ALTER TABLE notification_channels ADD COLUMN version int NOT NULL DEFAULT 1 CHECK (version >= 1);

-- Add version column to alert_rules for optimistic locking
ALTER TABLE alert_rules ADD COLUMN version int NOT NULL DEFAULT 1 CHECK (version >= 1);

-- Add version column to template_monitors for optimistic locking
ALTER TABLE template_monitors ADD COLUMN version int NOT NULL DEFAULT 1 CHECK (version >= 1);

-- Fix quiet hours CHECK constraint: replace column-level constraints with single table constraint
-- First drop the existing column-level CHECK constraints
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_quiet_start_utc_check;
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_quiet_end_utc_check;

-- Add a single table-level CHECK constraint that ensures both quiet_start_utc and quiet_end_utc are either both NULL or both NOT NULL
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_quiet_hours_check
  CHECK ((quiet_start_utc IS NULL) = (quiet_end_utc IS NULL));

COMMIT;