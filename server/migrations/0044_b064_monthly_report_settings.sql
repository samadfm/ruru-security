-- SPDX-License-Identifier: AGPL-3.0-only
-- B-064: Monthly compliance report settings and immutable snapshots per Client.
-- Run as ruru_owner after 0043.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Monthly report settings per Client (opt-in, schedule, detail level, recipients)
CREATE TABLE monthly_report_settings (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id             uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  enabled               boolean NOT NULL DEFAULT false,
  cadence               text NOT NULL DEFAULT 'monthly' CHECK (cadence IN ('monthly', 'weekly')),
  day_of_month          int NOT NULL DEFAULT 1 CHECK (day_of_month BETWEEN 1 AND 28),
  detail_level          text NOT NULL DEFAULT 'executive' CHECK (detail_level IN ('executive', 'technical')),
  recipient_ids         uuid[] NOT NULL DEFAULT '{}', -- references client_recipients(id) in same tenant
  msp_branding_override boolean NOT NULL DEFAULT false, -- when true, use Client branding instead of MSP
  created_by            uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id)
);

CREATE INDEX monthly_report_settings_tenant_idx ON monthly_report_settings (tenant_id);

ALTER TABLE monthly_report_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE monthly_report_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON monthly_report_settings
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 2. Monthly report snapshots (immutable, signed, hashed)
-- Each run creates one snapshot per Client with JSON data, PDF, and hash/signature
-- interim = true for on-demand interim reports (do not replace scheduled snapshot)
CREATE TABLE monthly_report_snapshots (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id             uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  period_start          timestamptz NOT NULL,
  period_end            timestamptz NOT NULL,
  detail_level          text NOT NULL CHECK (detail_level IN ('executive', 'technical')),
  interim               boolean NOT NULL DEFAULT false, -- true for on-demand interim reports
  json_data             jsonb NOT NULL,       -- full report data for reproducibility
  pdf_sha256            bytea NOT NULL,       -- SHA-256 of the PDF content
  pdf_data              bytea,                -- PDF content (NULL if > 5MB, stored in object storage in future)
  pdf_size_bytes        bigint NOT NULL,
  signature             bytea NOT NULL,       -- detached signature of json_data || pdf_sha256
  signed_by             uuid REFERENCES admins(id) ON DELETE RESTRICT, -- NULL for scheduled runs
  signed_at             timestamptz NOT NULL DEFAULT now(),
  generated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, period_start, period_end, detail_level, interim)
);

CREATE INDEX monthly_report_snapshots_tenant_idx ON monthly_report_snapshots (tenant_id, generated_at DESC);
CREATE INDEX monthly_report_snapshots_period_idx ON monthly_report_snapshots (tenant_id, period_start, period_end);

ALTER TABLE monthly_report_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE monthly_report_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON monthly_report_snapshots
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 3. Monthly report delivery log (tracks email sends per snapshot per recipient)
CREATE TABLE monthly_report_delivery_log (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  snapshot_id       uuid NOT NULL REFERENCES monthly_report_snapshots(id) ON DELETE CASCADE,
  recipient_id      uuid NOT NULL,  -- references client_recipients(id)
  recipient_email   text NOT NULL,
  status            text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed', 'bounced', 'portal_link')),
  message_id        text,
  error_detail      text,
  pdf_attached      boolean NOT NULL DEFAULT false,
  portal_link_sent  boolean NOT NULL DEFAULT false,
  attempted_at      timestamptz NOT NULL DEFAULT now(),
  delivered_at      timestamptz
);

CREATE INDEX monthly_report_delivery_log_snapshot_idx ON monthly_report_delivery_log (snapshot_id);
CREATE INDEX monthly_report_delivery_log_tenant_idx ON monthly_report_delivery_log (tenant_id, attempted_at DESC);

ALTER TABLE monthly_report_delivery_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE monthly_report_delivery_log FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON monthly_report_delivery_log
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON
  monthly_report_settings,
  monthly_report_snapshots,
  monthly_report_delivery_log
TO ruru_app;

COMMIT;