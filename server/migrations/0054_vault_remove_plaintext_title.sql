-- SPDX-License-Identifier: AGPL-3.0-only
-- Remove plaintext title column from vault_items (zero knowledge vault)
-- Run as ruru_owner after 0053.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Remove the plaintext title column from vault_items
-- Title is now stored inside the encrypted ItemData payload (ciphertext)
ALTER TABLE vault_items DROP COLUMN title;

COMMIT;