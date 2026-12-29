-- SPDX-License-Identifier: AGPL-3.0-only
-- Per-Client alert and report recipients (docs/design/B-056-client-workspace.md section 3).
-- Backfills any existing tenants.alert_email as the initial recipient for that Client,
-- and enforces FORCE ROW LEVEL SECURITY on client_recipients.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE client_recipients (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name             text NOT NULL DEFAULT '' CHECK (char_length(name) <= 128),
  email            text NOT NULL CHECK (char_length(btrim(email)) BETWEEN 3 AND 254),
  alert_categories text[] NOT NULL DEFAULT ARRAY['all']::text[] CHECK (cardinality(alert_categories) <= 16),
  report_types     text[] NOT NULL DEFAULT ARRAY[]::text[] CHECK (cardinality(report_types) <= 16),
  min_severity     text NOT NULL DEFAULT 'high' CHECK (min_severity IN ('low', 'medium', 'high', 'critical')),
  created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX client_recipients_tenant_lower_email
  ON client_recipients (tenant_id, lower(btrim(email)));

CREATE INDEX client_recipients_tenant_created_idx
  ON client_recipients (tenant_id, created_at ASC);

-- Temporarily load all registered tenant IDs into the transaction RLS setting so
-- the non-superuser migration role can read tenants under FORCE ROW LEVEL SECURITY
-- and backfill each legacy alert_email as the first recipient.
SELECT set_config(
  'ruru.tenant_ids',
  COALESCE((SELECT string_agg(t::text, ',') FROM ruru_all_tenant_ids() AS t), ''),
  true
);

INSERT INTO client_recipients (tenant_id, name, email, alert_categories, report_types, min_severity)
SELECT t.id,
       COALESCE(NULLIF(btrim(t.contact_person), ''), t.name),
       btrim(t.alert_email),
       ARRAY['all']::text[],
       ARRAY[]::text[],
       'high'
  FROM tenants t
 WHERE btrim(t.alert_email) <> ''
   AND position('@' in btrim(t.alert_email)) > 1
ON CONFLICT DO NOTHING;

SELECT set_config('ruru.tenant_ids', '', true);

ALTER TABLE client_recipients ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_recipients FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_recipients
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON client_recipients TO ruru_app;

COMMIT;
