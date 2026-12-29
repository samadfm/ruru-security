-- SPDX-License-Identifier: AGPL-3.0-only
-- Vault browser extension deployment settings.
-- Chrome Web Store and Edge Add-ons extension IDs configured at installation level.

BEGIN;

ALTER TABLE installation
  ADD COLUMN IF NOT EXISTS chrome_extension_id TEXT DEFAULT '',
  ADD COLUMN IF NOT EXISTS edge_extension_id TEXT DEFAULT '';

-- Constraints: extension IDs must be 32 lowercase chars a-p or empty
ALTER TABLE installation
  ADD CONSTRAINT installation_chrome_extension_id_format
    CHECK (chrome_extension_id = '' OR chrome_extension_id ~ '^[a-p]{32}$'),
  ADD CONSTRAINT installation_edge_extension_id_format
    CHECK (edge_extension_id = '' OR edge_extension_id ~ '^[a-p]{32}$');

GRANT SELECT, UPDATE ON installation TO ruru_app;

COMMIT;