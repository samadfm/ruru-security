-- SPDX-License-Identifier: AGPL-3.0-only
-- Add fixed_drives array to devices so the Files tab lists all fixed drives
-- reported by the agent instead of assuming C: only.
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS fixed_drives TEXT[] NOT NULL DEFAULT '{}';
