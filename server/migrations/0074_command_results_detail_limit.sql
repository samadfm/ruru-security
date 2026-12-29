-- SPDX-License-Identifier: AGPL-3.0-only
-- Command result detail: RMM tools return up to 200000 characters (process, service,
-- event log and file listings). The old limit of 4000 refused or cut those results.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE command_results DROP CONSTRAINT IF EXISTS command_results_detail_check;
ALTER TABLE command_results
  ADD CONSTRAINT command_results_detail_check CHECK (length(detail) <= 210000);

COMMIT;