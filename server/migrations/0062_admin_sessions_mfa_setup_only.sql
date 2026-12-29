-- SPDX-License-Identifier: AGPL-3.0-only
-- Add mfa_setup_only column to admin_sessions for MFA re-enrollment tracking.
-- Run as ruru_owner after 0061.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE admin_sessions
  ADD COLUMN IF NOT EXISTS mfa_setup_only boolean NOT NULL DEFAULT false;

COMMIT;