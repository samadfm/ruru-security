-- SPDX-License-Identifier: AGPL-3.0-only
-- Legacy remote desktop relay settings per Client (retained for backwards
-- compatibility with existing data; no longer used by Ruru remote desktop).

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE remote_relay_settings (
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  relay_host       text NOT NULL CHECK (char_length(relay_host) BETWEEN 1 AND 253),
  relay_public_key text NOT NULL CHECK (char_length(relay_public_key) BETWEEN 16 AND 256),
  updated_by       uuid REFERENCES admins(id) ON DELETE SET NULL,
  updated_at       timestamptz NOT NULL DEFAULT now(),
  created_at       timestamptz NOT NULL DEFAULT now(),
  created_by       uuid REFERENCES admins(id) ON DELETE SET NULL,
  previous_host    text,
  reason           text CHECK (reason IS NULL OR char_length(reason) <= 256),
  PRIMARY KEY (tenant_id)
);

CREATE INDEX remote_relay_settings_updated_by_idx ON remote_relay_settings (updated_by);

ALTER TABLE remote_relay_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE remote_relay_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON remote_relay_settings
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON remote_relay_settings TO ruru_app;

ALTER TABLE devices
  ADD COLUMN IF NOT EXISTS remote_desktop_id text NOT NULL DEFAULT '' CHECK (char_length(remote_desktop_id) <= 64);

COMMIT;
