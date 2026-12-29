-- SPDX-License-Identifier: AGPL-3.0-only
-- T-106: Add Low and Medium built-in policy templates with fixed UUIDs.
-- These are seeded by the application on tenant creation, not in this migration.
-- UUIDs are fixed:
-- Low:                  44444444-4444-4444-8444-444444444444
-- Medium:               55555555-5555-4555-8555-555555555555

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- No schema changes needed. The application layer seeds these templates.
-- This migration documents the fixed UUIDs and ensures the numbering is reserved.

COMMIT;