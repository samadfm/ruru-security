-- SPDX-License-Identifier: AGPL-3.0-only
-- 0057 is intentionally a no-op. The constraints it used to add are already created inside 0056_diag_bundles.sql.
-- Kept so migration numbering stays continuous and no installation sees a duplicate constraint error.

BEGIN;
SELECT 1;
COMMIT;
