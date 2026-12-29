-- SPDX-License-Identifier: AGPL-3.0-only
-- B-022, B-023, B-033: Vetted software catalogue with winget package IDs, pinned sources and hashes.
-- Per-Client allowed catalogue, install and uninstall as signed commands with step up and audit.
-- FORCE ROW LEVEL SECURITY on all tenant tables.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Software catalogue: vetted winget package entries managed by the MSP (installation-scoped).
-- Source must be a known winget source (e.g., 'winget', 'msstore'). Version is pinned.
-- SHA-256 hash of the installer is verified by the agent before execution.
CREATE TABLE software_catalogue (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  package_id        text NOT NULL CHECK (char_length(btrim(package_id)) BETWEEN 1 AND 256), -- e.g., 'Microsoft.VSCode'
  source            text NOT NULL CHECK (source IN ('winget', 'msstore')),                 -- pinned source
  version           text NOT NULL CHECK (char_length(btrim(version)) BETWEEN 1 AND 64),    -- pinned version
  installer_sha256  text NOT NULL CHECK (length(installer_sha256) = 64 AND installer_sha256 ~ '^[0-9a-f]+$'),
  display_name      text NOT NULL CHECK (char_length(btrim(display_name)) BETWEEN 1 AND 256),
  publisher         text NOT NULL DEFAULT '' CHECK (char_length(publisher) <= 256),
  description       text NOT NULL DEFAULT '' CHECK (char_length(description) <= 1024),
  is_enabled        boolean NOT NULL DEFAULT true,
  created_by        uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, package_id, source, version)
);

CREATE INDEX software_catalogue_tenant_enabled ON software_catalogue (tenant_id, is_enabled);

ALTER TABLE software_catalogue ENABLE ROW LEVEL SECURITY;
ALTER TABLE software_catalogue FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON software_catalogue
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Per-Client allowed catalogue entries. An MSP selects which catalogue entries
-- are available for a given Client. This is the "approved list per Client" from B-023.
CREATE TABLE client_software_catalogue (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  client_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  catalogue_id      uuid NOT NULL REFERENCES software_catalogue(id) ON DELETE CASCADE,
  allowed_by        uuid REFERENCES admins(id) ON DELETE SET NULL,
  allowed_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (client_id, catalogue_id)
);

CREATE INDEX client_software_catalogue_client ON client_software_catalogue (client_id);

ALTER TABLE client_software_catalogue ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_software_catalogue FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_software_catalogue
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Software command results: extends command_results with software-specific detail.
-- The existing command_results table (migration 0013) stores status/detail for all commands.
-- We add a software-specific detail table for richer reporting (exit code, stdout, etc).
CREATE TABLE software_command_results (
  command_id      uuid NOT NULL REFERENCES signed_commands(command_id) ON DELETE CASCADE,
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id       uuid NOT NULL,
  package_id      text NOT NULL CHECK (char_length(package_id) <= 256),
  source          text NOT NULL CHECK (source IN ('winget', 'msstore', 'installed')),
  version         text NOT NULL CHECK (char_length(version) <= 64),
  operation       text NOT NULL CHECK (operation IN ('install', 'uninstall')),
  exit_code       int,
  stdout          text CHECK (char_length(stdout) <= 8192),
  stderr          text CHECK (char_length(stderr) <= 8192),
  started_at      timestamptz NOT NULL DEFAULT now(),
  completed_at    timestamptz,
  PRIMARY KEY (command_id, device_id)
);

CREATE INDEX software_command_results_tenant_device ON software_command_results (tenant_id, device_id, started_at DESC);

ALTER TABLE software_command_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE software_command_results FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON software_command_results
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON
  software_catalogue,
  client_software_catalogue,
  software_command_results
TO ruru_app;

COMMIT;