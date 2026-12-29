-- SPDX-License-Identifier: AGPL-3.0-only
-- TASK 024: Email connectors for read-only mail security posture (M365 Graph, cPanel API).
-- Secrets are sealed with the server master key, never returned by any API,
-- shown once at creation, and audit logged on every change.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE email_connectors (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  connector_type      text NOT NULL CHECK (connector_type IN ('microsoft365', 'cpanel')),
  name                text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
  app_id              text CHECK (char_length(btrim(app_id)) BETWEEN 1 AND 128),
  -- M365: app (client) ID from Entra app registration, not a secret.
  -- cPanel: cPanel/WHM username or domain, not a secret.
  secret_encrypted    bytea,
  -- sealed client secret (M365) or API token (cPanel) with the server master key
  secret_hmac         bytea,
  -- HMAC-SHA256 of plaintext secret, used to verify a presented secret without decryption
  config_json         jsonb NOT NULL DEFAULT '{}'::jsonb,
  -- connector-specific config: M365 tenant domain, cPanel WHM host/port
  enabled             boolean NOT NULL DEFAULT false,
  last_tested_at      timestamptz,
  last_test_result    text,
  created_by          uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, connector_type, name)
);

CREATE INDEX email_connectors_tenant_idx ON email_connectors (tenant_id, connector_type, enabled);

ALTER TABLE email_connectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE email_connectors FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON email_connectors
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON email_connectors TO ruru_app;

COMMIT;
