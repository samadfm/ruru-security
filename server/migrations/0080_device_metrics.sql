-- SPDX-License-Identifier: AGPL-3.0-only
-- B-102: Device performance metrics time-series table with forced row level
-- security, 5-minute rollup support, and per-device live mode expiry.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE devices
  ADD COLUMN IF NOT EXISTS metrics_live_until timestamptz;

CREATE TABLE device_metrics (
  id                bigserial PRIMARY KEY,
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id         uuid NOT NULL,
  sampled_at        timestamptz NOT NULL,
  resolution        text NOT NULL DEFAULT '30s' CHECK (resolution IN ('30s', '5m')),
  cpu_pct           double precision NOT NULL DEFAULT 0 CHECK (cpu_pct >= 0 AND cpu_pct <= 100),
  ram_used_bytes    bigint NOT NULL DEFAULT 0 CHECK (ram_used_bytes >= 0),
  ram_total_bytes   bigint NOT NULL DEFAULT 0 CHECK (ram_total_bytes >= 0),
  disk_used_pct     double precision NOT NULL DEFAULT 0 CHECK (disk_used_pct >= 0 AND disk_used_pct <= 100),
  disks             jsonb NOT NULL DEFAULT '[]'::jsonb,
  disk_read_bps     bigint NOT NULL DEFAULT 0 CHECK (disk_read_bps >= 0),
  disk_write_bps    bigint NOT NULL DEFAULT 0 CHECK (disk_write_bps >= 0),
  net_in_bps        bigint NOT NULL DEFAULT 0 CHECK (net_in_bps >= 0),
  net_out_bps       bigint NOT NULL DEFAULT 0 CHECK (net_out_bps >= 0),
  uptime_seconds    bigint NOT NULL DEFAULT 0 CHECK (uptime_seconds >= 0),
  top_cpu_processes jsonb NOT NULL DEFAULT '[]'::jsonb,
  top_mem_processes jsonb NOT NULL DEFAULT '[]'::jsonb,
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX device_metrics_device_res_time_idx
  ON device_metrics (tenant_id, device_id, resolution, sampled_at DESC);

CREATE INDEX device_metrics_res_time_idx
  ON device_metrics (resolution, sampled_at);

-- Unique for every resolution so a replayed or duplicated sample is dropped.
CREATE UNIQUE INDEX device_metrics_rollup_uniq_idx
  ON device_metrics (tenant_id, device_id, resolution, sampled_at);

ALTER TABLE device_metrics ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_metrics FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON device_metrics
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON device_metrics TO ruru_app;
GRANT USAGE, SELECT ON SEQUENCE device_metrics_id_seq TO ruru_app;

COMMIT;
