-- SPDX-License-Identifier: AGPL-3.0-only
-- B-065: Revoke grants on remote shell tables (interactive remote shell removed from this release).
-- Signed scripts remain. Tables are kept for audit history; no new data will be written.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

REVOKE ALL ON remote_shell_sessions FROM ruru_app;
REVOKE ALL ON remote_shell_commands FROM ruru_app;

COMMIT;