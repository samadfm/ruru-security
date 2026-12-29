-- SPDX-License-Identifier: AGPL-3.0-only
-- B-058: Ruru managed shadow copy schedule on protected drives; after ransomware
-- detection, list files changed by the blocked process since the last shadow copy
-- and offer best effort restore with approval. UI says clearly this is best effort
-- from shadow copies, not a full rollback.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Shadow copy schedules managed by Ruru per tenant
CREATE TABLE shadow_copy_schedules (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id       uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  volume_path     text NOT NULL CHECK (char_length(btrim(volume_path)) BETWEEN 2 AND 260),
  schedule_cron   text NOT NULL CHECK (char_length(btrim(schedule_cron)) BETWEEN 5 AND 128),
  enabled         boolean NOT NULL DEFAULT true,
  max_storage_pct smallint NOT NULL DEFAULT 10 CHECK (max_storage_pct BETWEEN 1 AND 50),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, device_id, volume_path)
);

CREATE INDEX shadow_copy_schedules_tenant_device ON shadow_copy_schedules (tenant_id, device_id);

ALTER TABLE shadow_copy_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE shadow_copy_schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON shadow_copy_schedules
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Shadow copies created by the schedule (record of what VSS created)
CREATE TABLE shadow_copies (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id       uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  schedule_id     uuid NOT NULL REFERENCES shadow_copy_schedules(id) ON DELETE CASCADE,
  volume_path     text NOT NULL,
  vss_snapshot_id text NOT NULL CHECK (char_length(btrim(vss_snapshot_id)) BETWEEN 1 AND 256),
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  size_bytes      bigint NOT NULL DEFAULT 0 CHECK (size_bytes >= 0)
);

CREATE INDEX shadow_copies_tenant_device ON shadow_copies (tenant_id, device_id, created_at DESC);
CREATE INDEX shadow_copies_schedule_created ON shadow_copies (schedule_id, created_at DESC);

ALTER TABLE shadow_copies ENABLE ROW LEVEL SECURITY;
ALTER TABLE shadow_copies FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON shadow_copies
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Ransomware restore requests: admin-approved best effort restore from a shadow copy
CREATE TABLE ransomware_restore_requests (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id           uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  alert_id            uuid NOT NULL,  -- references alerts table (same tenant)
  shadow_copy_id      uuid NOT NULL REFERENCES shadow_copies(id) ON DELETE RESTRICT,
  process_guid        text NOT NULL CHECK (char_length(btrim(process_guid)) BETWEEN 1 AND 128),
  process_name        text NOT NULL CHECK (char_length(btrim(process_name)) BETWEEN 1 AND 256),
  files_to_restore    jsonb NOT NULL DEFAULT '[]'::jsonb,  -- array of {path, size, modified_at}
  status              text NOT NULL DEFAULT 'pending_approval'
                        CHECK (status IN ('pending_approval', 'approved', 'executing', 'completed', 'failed', 'cancelled')),
  requested_by        uuid REFERENCES admins(id),
  approved_by         uuid REFERENCES admins(id),
  approved_at         timestamptz,
  started_at          timestamptz,
  completed_at        timestamptz,
  result_detail       text CHECK (length(result_detail) <= 4000),
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX ransomware_restore_tenant_device ON ransomware_restore_requests (tenant_id, device_id, created_at DESC);
CREATE INDEX ransomware_restore_alert ON ransomware_restore_requests (alert_id);

ALTER TABLE ransomware_restore_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE ransomware_restore_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON ransomware_restore_requests
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Per-file restore results for audit trail
CREATE TABLE ransomware_restore_results (
  request_id      uuid NOT NULL REFERENCES ransomware_restore_requests(id) ON DELETE CASCADE,
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  file_path       text NOT NULL CHECK (char_length(btrim(file_path)) BETWEEN 1 AND 4096),
  original_size   bigint NOT NULL DEFAULT 0 CHECK (original_size >= 0),
  restored_size   bigint NOT NULL DEFAULT 0 CHECK (restored_size >= 0),
  status          text NOT NULL CHECK (status IN ('restored', 'failed', 'skipped', 'not_in_shadow')),
  error_detail    text CHECK (length(error_detail) <= 1000),
  completed_at    timestamptz,
  PRIMARY KEY (request_id, file_path)
);

CREATE INDEX ransomware_restore_results_tenant ON ransomware_restore_results (tenant_id, completed_at DESC);

ALTER TABLE ransomware_restore_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE ransomware_restore_results FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON ransomware_restore_results
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON
  shadow_copy_schedules,
  shadow_copies,
  ransomware_restore_requests,
  ransomware_restore_results
TO ruru_app;

COMMIT;