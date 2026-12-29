-- SPDX-License-Identifier: AGPL-3.0-only
-- B-100 (task 080-1): Remote access sessions table, client unattended setting,
-- and device one-time password columns for attended remote sessions.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE tenants
  ADD COLUMN remote_unattended_allowed boolean NOT NULL DEFAULT false;

ALTER TABLE devices
  ADD COLUMN remote_otp_hash       bytea,
  ADD COLUMN remote_otp_expires_at timestamptz,
  ADD COLUMN remote_otp_failures   integer NOT NULL DEFAULT 0;

CREATE TABLE remote_sessions (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id   uuid NOT NULL,
  admin_id    uuid REFERENCES admins(id) ON DELETE SET NULL,
  mode        text NOT NULL CHECK (mode IN ('attended', 'unattended')),
  started_at  timestamptz NOT NULL DEFAULT now(),
  ended_at    timestamptz,
  end_reason  text CHECK (end_reason IS NULL OR char_length(end_reason) <= 256),
  viewer_ip   inet,
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX remote_sessions_tenant_started_idx ON remote_sessions (tenant_id, started_at DESC);
CREATE INDEX remote_sessions_device_idx ON remote_sessions (tenant_id, device_id, started_at DESC);

ALTER TABLE remote_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE remote_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON remote_sessions
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON remote_sessions TO ruru_app;

COMMIT;
