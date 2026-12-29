-- SPDX-License-Identifier: AGPL-3.0-only
-- B-024: Windows Update approval, rings, maintenance windows, reboot rules.
-- FORCE ROW LEVEL SECURITY on all tenant tables.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Windows Update approval/decline decisions per Client per KB.
-- An approved KB will be installed on devices in the Client according to their ring and maintenance window.
-- A declined KB will never be installed.
CREATE TABLE client_update_approvals (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id          uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kb                 text NOT NULL CHECK (length(kb) BETWEEN 1 AND 32),
  title              text NOT NULL DEFAULT '' CHECK (length(title) <= 256),
  severity           text NOT NULL DEFAULT 'Unspecified' CHECK (severity IN ('Critical', 'Important', 'Moderate', 'Low', 'Unspecified')),
  decision           text NOT NULL CHECK (decision IN ('pending', 'approved', 'declined')),
  decided_by         uuid REFERENCES admins(id) ON DELETE SET NULL,
  decided_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, kb)
);

ALTER TABLE client_update_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_update_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_update_approvals
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

CREATE INDEX client_update_approvals_tenant_decision ON client_update_approvals (tenant_id, decision);

-- Update rings per Client for staged rollout (test devices first, then broad).
-- Each Client can define multiple rings with a name and a device filter (site, tags, or explicit device list).
CREATE TABLE client_update_rings (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id          uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name               text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
  description        text NOT NULL DEFAULT '' CHECK (length(description) <= 512),
  order_index        int  NOT NULL DEFAULT 0 CHECK (order_index >= 0),
  -- Ring membership criteria (all optional; a device matches if ALL specified criteria match)
  site_id            uuid REFERENCES client_sites(id) ON DELETE SET NULL,
  tags               text[] NOT NULL DEFAULT '{}'::text[],
  device_ids         uuid[] NOT NULL DEFAULT '{}'::uuid[],
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

ALTER TABLE client_update_rings ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_update_rings FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_update_rings
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Maintenance windows per Client.
-- Defines when approved updates may be installed and whether a reboot is allowed.
CREATE TABLE client_maintenance_windows (
  id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id                   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name                        text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
  description                 text NOT NULL DEFAULT '' CHECK (length(description) <= 512),
  -- Schedule: cron expression (UTC) or simple weekly windows
  schedule_type               text NOT NULL DEFAULT 'weekly' CHECK (schedule_type IN ('weekly', 'cron')),
  -- For weekly: array of day numbers (0=Sun .. 6=Sat)
  weekly_days                 int[] NOT NULL DEFAULT '{}'::int[] CHECK (array_length(weekly_days, 1) IS NULL OR array_length(weekly_days, 1) <= 7),
  -- For weekly: start and end time of day (UTC)
  window_start_utc            time NOT NULL DEFAULT '02:00',
  window_end_utc              time NOT NULL DEFAULT '06:00',
  -- For cron: standard cron expression (UTC)
  cron_expression             text,
  -- Reboot policy
  reboot_policy               text NOT NULL DEFAULT 'if_required' CHECK (reboot_policy IN ('never', 'if_required', 'always')),
  -- User notice before reboot (minutes)
  reboot_notice_minutes       int NOT NULL DEFAULT 15 CHECK (reboot_notice_minutes BETWEEN 0 AND 1440),
  -- Force reboot after notice expires even if user defers
  reboot_force_after_minutes  int NOT NULL DEFAULT 120 CHECK (reboot_force_after_minutes BETWEEN 0 AND 10080),
  -- Deadline: install by this many days after approval (0 = no deadline)
  deadline_days               int NOT NULL DEFAULT 0 CHECK (deadline_days BETWEEN 0 AND 365),
  -- Ring this window applies to (NULL = all rings)
  ring_id                     uuid REFERENCES client_update_rings(id) ON DELETE SET NULL,
  enabled                     boolean NOT NULL DEFAULT true,
  created_at                  timestamptz NOT NULL DEFAULT now(),
  updated_at                  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE client_maintenance_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_maintenance_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_maintenance_windows
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Per-device update installation status and results.
-- Tracks each KB on each device through the approval -> scheduled -> installing -> installed/failed lifecycle.
CREATE TABLE device_update_status (
  id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id                   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id                   uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kb                          text NOT NULL CHECK (length(kb) BETWEEN 1 AND 32),
  title                       text NOT NULL DEFAULT '' CHECK (length(title) <= 256),
  severity                    text NOT NULL DEFAULT 'Unspecified' CHECK (severity IN ('Critical', 'Important', 'Moderate', 'Low', 'Unspecified')),
  -- Current state of this update on this device
  status                      text NOT NULL DEFAULT 'pending_approval'
    CHECK (status IN ('pending_approval', 'approved', 'declined', 'scheduled', 'downloading', 'installing', 'installed', 'failed', 'reboot_pending', 'rebooting')),
  -- Ring the device was in when this update was processed
  ring_id                     uuid REFERENCES client_update_rings(id) ON DELETE SET NULL,
  -- Maintenance window that scheduled this update
  window_id                   uuid REFERENCES client_maintenance_windows(id) ON DELETE SET NULL,
  -- Scheduled installation time (UTC)
  scheduled_at                timestamptz,
  -- Installation started at
  started_at                  timestamptz,
  -- Installation completed at (success or failure)
  completed_at                timestamptz,
  -- Reboot requested at
  reboot_requested_at         timestamptz,
  -- Reboot completed at
  reboot_completed_at         timestamptz,
  -- Error detail if failed
  error_detail                text,
  -- Agent-reported result detail
  result_detail               text,
  -- Last agent check-in that updated this row
  last_reported_at            timestamptz NOT NULL DEFAULT now(),
  created_at                  timestamptz NOT NULL DEFAULT now(),
  updated_at                  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, device_id, kb)
);

ALTER TABLE device_update_status ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_update_status FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON device_update_status
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

CREATE INDEX device_update_status_tenant_device ON device_update_status (tenant_id, device_id);
CREATE INDEX device_update_status_tenant_status ON device_update_status (tenant_id, status);
CREATE INDEX device_update_status_tenant_scheduled ON device_update_status (tenant_id, scheduled_at);

-- Ring assignment helper: tracks which ring each device currently belongs to (denormalized for fast scheduling).
CREATE TABLE device_ring_assignments (
  device_id           uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  ring_id             uuid REFERENCES client_update_rings(id) ON DELETE SET NULL,
  assigned_at         timestamptz NOT NULL DEFAULT now(),
  assigned_by         uuid REFERENCES admins(id) ON DELETE SET NULL
);

ALTER TABLE device_ring_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_ring_assignments FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON device_ring_assignments
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Signed command action for Windows Update install (extends B-017 allowlist).
-- Action: "windows_update.install"
-- Params: { kb: string, title: string, severity: string, deadline?: string, reboot_policy: "never" | "if_required" | "always", reboot_notice_minutes: int, reboot_force_after_minutes: int }

GRANT SELECT, INSERT, UPDATE, DELETE ON
  client_update_approvals,
  client_update_rings,
  client_maintenance_windows,
  device_update_status,
  device_ring_assignments
TO ruru_app;

COMMIT;