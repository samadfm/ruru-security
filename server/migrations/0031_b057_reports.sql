-- SPDX-License-Identifier: AGPL-3.0-only
-- B-057: Monthly security reports, compliance evidence PDFs, device inventory, patch status, accepted risks, audit log export.
-- Run as ruru_owner after 0030.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Report templates and generated reports tracking
CREATE TABLE report_templates (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  type        text NOT NULL CHECK (type IN ('monthly_security', 'compliance_evidence', 'device_inventory', 'patch_status', 'accepted_risks', 'audit_log')),
  config      jsonb NOT NULL DEFAULT '{}'::jsonb,  -- schedule, recipients, options
  enabled     boolean NOT NULL DEFAULT true,
  created_by  uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX report_templates_tenant_idx ON report_templates (tenant_id);

ALTER TABLE report_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_templates FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON report_templates
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 2. Generated report records (audit trail of what was generated and sent)
CREATE TABLE generated_reports (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  template_id     uuid REFERENCES report_templates(id) ON DELETE SET NULL,
  report_type     text NOT NULL CHECK (report_type IN ('monthly_security', 'compliance_evidence', 'device_inventory', 'patch_status', 'accepted_risks', 'audit_log')),
  status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'generating', 'completed', 'failed', 'sent')),
  format          text NOT NULL CHECK (format IN ('pdf', 'csv', 'json')),
  file_size_bytes bigint,
  file_sha256     bytea,
  generated_by    uuid REFERENCES admins(id) ON DELETE SET NULL,
  generated_at    timestamptz NOT NULL DEFAULT now(),
  completed_at    timestamptz,
  error_detail    text,
  period_start    timestamptz,
  period_end      timestamptz
);

CREATE INDEX generated_reports_tenant_idx ON generated_reports (tenant_id, generated_at DESC);
CREATE INDEX generated_reports_template_idx ON generated_reports (tenant_id, template_id, generated_at DESC);

ALTER TABLE generated_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE generated_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON generated_reports
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 3. Report recipients (already in 0020_client_recipients.sql with report_types field)
-- No new table needed, but we track email delivery attempts here

CREATE TABLE report_delivery_log (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  report_id      uuid NOT NULL REFERENCES generated_reports(id) ON DELETE CASCADE,
  recipient_id   uuid NOT NULL,  -- references client_recipients(id)
  recipient_email text NOT NULL,
  status         text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed', 'bounced')),
  message_id     text,
  error_detail   text,
  attempted_at   timestamptz NOT NULL DEFAULT now(),
  delivered_at   timestamptz
);

CREATE INDEX report_delivery_log_report_idx ON report_delivery_log (report_id);

ALTER TABLE report_delivery_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_delivery_log FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON report_delivery_log
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 4. Compliance evidence records (signed and dated per control per device)
-- This table stores the compliance evaluation results that can be exported as PDF
CREATE TABLE compliance_evidence (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  framework           text NOT NULL CHECK (framework IN ('essential_eight', 'cis_v8')),  -- B-051 Pro adds CIS
  control_id          text NOT NULL CHECK (length(control_id) BETWEEN 1 AND 64),
  control_title       text NOT NULL CHECK (length(control_title) BETWEEN 1 AND 256),
  device_id           uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  device_hostname     text NOT NULL,
  result              text NOT NULL CHECK (result IN ('pass', 'fail', 'not_applicable', 'unknown')),
  evidence_json       jsonb NOT NULL DEFAULT '{}'::jsonb,  -- detailed evidence for the result
  evaluated_at        timestamptz NOT NULL DEFAULT now(),
  evaluator_version   text NOT NULL DEFAULT '1.0',
  signature           bytea,  -- detached signature of the evidence row (B-051 Pro)
  signed_by           uuid REFERENCES admins(id) ON DELETE SET NULL,
  signed_at           timestamptz
);

CREATE INDEX compliance_evidence_tenant_idx ON compliance_evidence (tenant_id, evaluated_at DESC);
CREATE INDEX compliance_evidence_control_idx ON compliance_evidence (tenant_id, framework, control_id, device_id);
CREATE UNIQUE INDEX compliance_evidence_unique_idx
ON compliance_evidence (tenant_id, framework, control_id, device_id, evaluated_at);

ALTER TABLE compliance_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON compliance_evidence
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 5. Accepted risks register (extends health_exemptions with more detail for reporting)
-- Note: health_exemptions table already exists from 0014_b053_health_exemptions.sql
-- This table provides a reporting view with additional fields for the accepted risks register
CREATE TABLE accepted_risks (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id             uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  health_exemption_id   uuid NOT NULL,  -- references health_exemptions(id) in same tenant
  risk_description      text NOT NULL CHECK (length(risk_description) BETWEEN 20 AND 2000),
  business_justification text NOT NULL CHECK (length(business_justification) BETWEEN 20 AND 2000),
  compensating_controls text,
  approver_id           uuid NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
  approved_at           timestamptz NOT NULL DEFAULT now(),
  review_date           timestamptz NOT NULL,
  status                text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'expired', 'revoked', 'reviewed')),
  revoked_at            timestamptz,
  revoked_by            uuid REFERENCES admins(id) ON DELETE SET NULL
);

CREATE INDEX accepted_risks_tenant_idx ON accepted_risks (tenant_id, status, review_date);

ALTER TABLE accepted_risks ENABLE ROW LEVEL SECURITY;
ALTER TABLE accepted_risks FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON accepted_risks
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON
  report_templates,
  generated_reports,
  report_delivery_log,
  compliance_evidence,
  accepted_risks
TO ruru_app;

COMMIT;