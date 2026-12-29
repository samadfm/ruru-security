-- SPDX-License-Identifier: AGPL-3.0-only
-- Per-Client email identity overrides on the MSP mail server
-- (docs/design/B-056-client-workspace.md section 4, option B).
-- Enforces FORCE ROW LEVEL SECURITY on client_email_settings.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE client_email_settings (
  tenant_id    uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  display_name text NOT NULL DEFAULT '' CHECK (char_length(display_name) <= 128),
  reply_to     text NOT NULL DEFAULT '' CHECK (char_length(reply_to) <= 254),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE client_email_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_email_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_email_settings
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON client_email_settings TO ruru_app;

COMMIT;
