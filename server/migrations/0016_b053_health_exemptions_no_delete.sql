-- SPDX-License-Identifier: AGPL-3.0-only
-- Health exemptions are an accepted risk audit record (revoke via UPDATE, never DELETE).

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

REVOKE DELETE ON health_exemptions FROM ruru_app;

COMMIT;
