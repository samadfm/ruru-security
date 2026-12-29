-- SPDX-License-Identifier: AGPL-3.0-only
-- B-040 Ruru Security Home: edition column on tenants to enable Home mode.
-- Run as ruru_owner after 0032.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Edition defines the feature set available to a tenant.
-- 'home' = one family per tenant, simple console, no MSP screens, web protection with simple block lists, password vault, no business reports.
-- 'standard' = full SMB features (current default).
-- 'pro' = future advanced features.
ALTER TABLE tenants
  ADD COLUMN edition text NOT NULL DEFAULT 'standard'
  CHECK (edition IN ('home', 'standard', 'pro'));

-- Home edition tenants represent a single family (1:1 mapping).
-- No separate Client table exists; the tenant IS the client.
-- The edition column on tenants already distinguishes Home edition.

-- Add edition to the installation meta endpoint response for the console to detect Home mode.
-- No schema change needed; the setup status endpoint already returns installation info.

COMMIT;