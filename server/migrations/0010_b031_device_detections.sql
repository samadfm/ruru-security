-- SPDX-License-Identifier: AGPL-3.0-only
-- B-031: append only threat detection history per device (MSG-0172 B1).
-- Detections previously lived only in the latest device snapshot, so history
-- vanished once Defender events aged out. Rows are deduplicated per device,
-- time, threat and path, isolated per Client with FORCE RLS, and pruned after
-- 365 days by the server inside the reporting tenant's own transaction.

BEGIN;

-- Same tenant foreign key target: a detection can only point at a device of
-- its own Client (a plain FK on id would bypass RLS across tenants).
ALTER TABLE devices ADD CONSTRAINT devices_id_tenant_key UNIQUE (id, tenant_id);

CREATE TABLE device_detections (
  id            bigserial PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id     uuid NOT NULL,
  detected_at   timestamptz NOT NULL,
  threat_name   text NOT NULL CHECK (length(threat_name) BETWEEN 1 AND 160),
  resource_path text NOT NULL DEFAULT '' CHECK (length(resource_path) <= 512),
  action_taken  text NOT NULL DEFAULT '' CHECK (length(action_taken) <= 96),
  severity      text NOT NULL DEFAULT '' CHECK (length(severity) <= 32),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (device_id, tenant_id) REFERENCES devices (id, tenant_id) ON DELETE CASCADE,
  UNIQUE (tenant_id, device_id, detected_at, threat_name, resource_path)
);

CREATE INDEX device_detections_tenant_time ON device_detections (tenant_id, detected_at DESC);

ALTER TABLE device_detections ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_detections FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON device_detections
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, DELETE ON device_detections TO ruru_app;
GRANT USAGE, SELECT ON SEQUENCE device_detections_id_seq TO ruru_app;

COMMIT;
