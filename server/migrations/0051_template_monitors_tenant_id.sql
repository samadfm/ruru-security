-- SPDX-License-Identifier: AGPL-3.0-only
-- T-098: Add tenant_id to template_monitors with composite FK to monitor_templates
-- and standard ruru_tenant_isolation policy.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Add tenant_id column to template_monitors as nullable first
ALTER TABLE template_monitors
  ADD COLUMN tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE;

-- Update existing rows: set tenant_id from the parent monitor_template
UPDATE template_monitors tm
SET tenant_id = mt.tenant_id
FROM monitor_templates mt
WHERE tm.template_id = mt.id;

-- Now make tenant_id NOT NULL after backfill
ALTER TABLE template_monitors
  ALTER COLUMN tenant_id SET NOT NULL;

-- Add composite unique constraint for (tenant_id, id)
ALTER TABLE template_monitors
  ADD CONSTRAINT template_monitors_tenant_id_key UNIQUE (tenant_id, id);

-- Change the foreign key from template_monitors.template_id -> monitor_templates.id
-- to template_monitors.(tenant_id, template_id) -> monitor_templates.(tenant_id, id)
ALTER TABLE template_monitors DROP CONSTRAINT IF EXISTS template_monitors_template_id_fkey;
ALTER TABLE template_monitors ADD CONSTRAINT template_monitors_template_fk
    FOREIGN KEY (tenant_id, template_id) REFERENCES monitor_templates (tenant_id, id) ON DELETE CASCADE;

-- Add index for tenant-scoped queries
CREATE INDEX template_monitors_tenant_template ON template_monitors (tenant_id, template_id);

-- Drop the old subquery-based policy
DROP POLICY IF EXISTS ruru_tenant_isolation ON template_monitors;

-- Enable and force row level security with standard policy
ALTER TABLE template_monitors ENABLE ROW LEVEL SECURITY;
ALTER TABLE template_monitors FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON template_monitors
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Grant to ruru_app
GRANT SELECT, INSERT, UPDATE, DELETE ON template_monitors TO ruru_app;

COMMIT;