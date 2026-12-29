-- SPDX-License-Identifier: AGPL-3.0-only
-- T-107: Clarify that built-in policy templates are seeded at runtime, not by this migration.
-- Migration 0066 reserved fixed UUIDs for Low and Medium templates but did not seed them.
-- The application seeds all five built-in templates (Recommended, Strict, Monitor only, Low, Medium)
-- on tenant creation and at server startup for existing tenants via EnsureBuiltinPolicyTemplates.
-- This migration documents the behavior and reserves the numbering.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- No schema changes. This migration only documents the correct behavior.

COMMIT;
