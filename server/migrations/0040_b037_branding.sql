-- SPDX-License-Identifier: AGPL-3.0-only
-- White label branding for MSPs and Clients.
-- MSP (the installing tenant, IsSelf=true) gets logo, name, colour.
-- Client (each tenant) gets logo for reports.
-- Only PNG or WebP up to 256 KB, decoded and re-encoded server side, no SVG.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- MSP branding fields (only meaningful on the IsSelf tenant)
ALTER TABLE tenants
  ADD COLUMN msp_logo        bytea,                                    -- re-encoded PNG/WebP, max 256 KB
  ADD COLUMN msp_name        text NOT NULL DEFAULT '' CHECK (length(msp_name) <= 512),
  ADD COLUMN msp_colour      text NOT NULL DEFAULT '' CHECK (msp_colour = '' OR msp_colour ~ '^#[0-9a-fA-F]{6}$');

-- Client branding fields (per Client, used in reports)
ALTER TABLE tenants
  ADD COLUMN client_logo     bytea;                                    -- re-encoded PNG/WebP, max 256 KB

COMMIT;