-- SPDX-License-Identifier: AGPL-3.0-only
-- B-065: Script library per MSP (PowerShell and bash) with versions; every run is a signed command
-- with passkey approval, audited, output stored. Time limited remote shell session to 1 device
-- opened with passkey approval and recorded in the audit log.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Script library entries per tenant (MSP). Each entry has multiple versions.
-- Built-in scripts have tenant_id = NULL and is_builtin = true.
-- Custom scripts have tenant_id set and is_builtin = false.
CREATE TABLE script_library (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name                text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  description         text NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
  script_type         text NOT NULL CHECK (script_type IN ('powershell', 'bash')),
  is_builtin          boolean NOT NULL DEFAULT false,
  created_by          text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 254),
  created_by_id       uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  CHECK ((tenant_id IS NOT NULL) = (is_builtin = false))
);

CREATE UNIQUE INDEX script_library_tenant_name_custom
  ON script_library (tenant_id, name)
  WHERE is_builtin = false;

CREATE INDEX script_library_tenant ON script_library (tenant_id, created_at DESC) WHERE tenant_id IS NOT NULL;

ALTER TABLE script_library ENABLE ROW LEVEL SECURITY;
ALTER TABLE script_library FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON script_library
  USING (tenant_id = ANY (ruru_tenants()) OR is_builtin = true)
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Script versions. Each version is immutable once created.
-- For built-in scripts, tenant_id is NULL (inherited from script_library).
-- For custom scripts, tenant_id matches the script_library tenant_id.
-- The tenant_id consistency with script_library.is_builtin is enforced by the application.
CREATE TABLE script_versions (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  script_id           uuid NOT NULL REFERENCES script_library(id) ON DELETE CASCADE,
  tenant_id           uuid REFERENCES tenants(id) ON DELETE CASCADE,
  version             int NOT NULL CHECK (version >= 1),
  content             text NOT NULL CHECK (char_length(content) BETWEEN 1 AND 200000),
  content_sha256      text NOT NULL CHECK (length(content_sha256) = 64),
  params_schema       jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by          text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 254),
  created_by_id       uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (script_id, version)
);

CREATE INDEX script_versions_script ON script_versions (script_id, version DESC);
CREATE INDEX script_versions_tenant ON script_versions (tenant_id, script_id) WHERE tenant_id IS NOT NULL;

ALTER TABLE script_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE script_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON script_versions
  USING (tenant_id = ANY (ruru_tenants()) OR EXISTS (SELECT 1 FROM script_library WHERE id = script_versions.script_id AND is_builtin = true))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Script execution records (one per device per run).
CREATE TABLE script_executions (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  script_id           uuid NOT NULL REFERENCES script_library(id) ON DELETE CASCADE,
  script_version      int NOT NULL CHECK (script_version >= 1),
  device_id           uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  command_id          uuid NOT NULL REFERENCES signed_commands(command_id) ON DELETE CASCADE,
  params_json         jsonb NOT NULL DEFAULT '{}'::jsonb,
  status              text NOT NULL CHECK (status IN ('pending', 'running', 'executed', 'refused', 'failed', 'timeout')),
  exit_code           int,
  stdout              text CHECK (char_length(stdout) <= 100000),
  stderr              text CHECK (char_length(stderr) <= 100000),
  started_at          timestamptz,
  completed_at        timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (script_id, script_version) REFERENCES script_versions(script_id, version) ON DELETE CASCADE
);

CREATE INDEX script_executions_tenant_device ON script_executions (tenant_id, device_id, created_at DESC);
CREATE INDEX script_executions_command ON script_executions (command_id);

ALTER TABLE script_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE script_executions FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON script_executions
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Remote shell sessions (time limited, 1 device, passkey approved, recorded in audit).
-- Only the session_token_hash is stored; the plaintext token is returned once on create.
CREATE TABLE remote_shell_sessions (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id           uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  command_id          uuid NOT NULL REFERENCES signed_commands(command_id) ON DELETE CASCADE,
  shell_type          text NOT NULL CHECK (shell_type IN ('powershell', 'bash', 'cmd')),
  status              text NOT NULL CHECK (status IN ('pending', 'active', 'closed', 'expired', 'failed')),
  session_token_hash  text NOT NULL CHECK (length(session_token_hash) = 64),
  created_by          text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 254),
  created_by_id       uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  expires_at          timestamptz NOT NULL
                          CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours'),
  closed_at           timestamptz,
  closed_reason       text CHECK (char_length(closed_reason) <= 500)
);

CREATE INDEX remote_shell_sessions_tenant_device ON remote_shell_sessions (tenant_id, device_id, created_at DESC);
CREATE UNIQUE INDEX remote_shell_sessions_token_hash ON remote_shell_sessions (session_token_hash);

ALTER TABLE remote_shell_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE remote_shell_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON remote_shell_sessions
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Remote shell command history (each command typed in the session).
CREATE TABLE remote_shell_commands (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id          uuid NOT NULL REFERENCES remote_shell_sessions(id) ON DELETE CASCADE,
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  sequence            int NOT NULL CHECK (sequence >= 1),
  command_text        text NOT NULL CHECK (char_length(command_text) BETWEEN 1 AND 8192),
  exit_code           int,
  stdout              text CHECK (char_length(stdout) <= 100000),
  stderr              text CHECK (char_length(stderr) <= 100000),
  started_at          timestamptz NOT NULL DEFAULT now(),
  completed_at        timestamptz
);

CREATE INDEX remote_shell_commands_session ON remote_shell_commands (session_id, sequence);

ALTER TABLE remote_shell_commands ENABLE ROW LEVEL SECURITY;
ALTER TABLE remote_shell_commands FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON remote_shell_commands
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON
  script_library,
  script_versions,
  script_executions,
  remote_shell_sessions,
  remote_shell_commands
TO ruru_app;

COMMIT;