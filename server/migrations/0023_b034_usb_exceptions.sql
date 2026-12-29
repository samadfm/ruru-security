-- SPDX-License-Identifier: AGPL-3.0-only
-- B-034: Time-limited USB/removable storage exceptions per Client or device.
-- Approved with passkey step-up, audited, max 90 days. FORCE ROW LEVEL SECURITY.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE usb_exceptions (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id           uuid REFERENCES devices(id) ON DELETE CASCADE,
  mode                text NOT NULL CHECK (mode IN ('allow', 'read_only')),
  reason              text NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 20 AND 1000),
  compensating_control text NOT NULL DEFAULT '' CHECK (char_length(compensating_control) <= 1000),
  created_by          text NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 254),
  created_by_id       uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  expires_at          timestamptz NOT NULL,
  revoked_at          timestamptz,
  revoked_by          text,
  UNIQUE (tenant_id, id)
);

CREATE INDEX usb_exceptions_tenant_active ON usb_exceptions (tenant_id, expires_at DESC)
  WHERE revoked_at IS NULL;
CREATE INDEX usb_exceptions_tenant_device ON usb_exceptions (tenant_id, device_id, expires_at DESC)
  WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX usb_exceptions_one_active_per_device
  ON usb_exceptions (tenant_id, device_id)
  WHERE revoked_at IS NULL;

ALTER TABLE usb_exceptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE usb_exceptions FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON usb_exceptions
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON usb_exceptions TO ruru_app;

COMMIT;