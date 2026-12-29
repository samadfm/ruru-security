-- SPDX-License-Identifier: AGPL-3.0-only
-- B-064: Fixes for monthly report snapshots - allow NULL signed_by for system runs, revoke UPDATE/DELETE.
-- Run as ruru_owner after 0044.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Allow signed_by to be NULL for scheduled system runs (no admin principal).
ALTER TABLE monthly_report_snapshots ALTER COLUMN signed_by DROP NOT NULL;

-- 2. Revoke UPDATE and DELETE on monthly_report_snapshots from ruru_app (immutable snapshots).
REVOKE UPDATE, DELETE ON monthly_report_snapshots FROM ruru_app;

COMMIT;