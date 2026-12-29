-- SPDX-License-Identifier: AGPL-3.0-only
-- T-098: Move built-in scripts to a separate read-only catalogue table without tenant_id.
-- Keep tenant scripts in tables with tenant_id NOT NULL and standard policy.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Create the built-in script catalogue table (installation-scoped, no tenant_id)
CREATE TABLE builtin_script_catalogue (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name                text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  description         text NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
  script_type         text NOT NULL CHECK (script_type IN ('powershell', 'bash')),
  content             text NOT NULL CHECK (char_length(content) BETWEEN 1 AND 200000),
  content_sha256      text NOT NULL CHECK (length(content_sha256) = 64),
  params_schema       jsonb NOT NULL DEFAULT '{}'::jsonb,
  version             int NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_by          text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 254),
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (name, script_type)
);

-- 2. Create built-in script versions table (immutable versions per catalogue entry)
CREATE TABLE builtin_script_versions (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  catalogue_id        uuid NOT NULL REFERENCES builtin_script_catalogue(id) ON DELETE CASCADE,
  version             int NOT NULL CHECK (version >= 1),
  content             text NOT NULL CHECK (char_length(content) BETWEEN 1 AND 200000),
  content_sha256      text NOT NULL CHECK (length(content_sha256) = 64),
  params_schema       jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by          text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 254),
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (catalogue_id, version)
);

CREATE INDEX builtin_script_versions_catalogue ON builtin_script_versions (catalogue_id, version DESC);

-- 3. Migrate existing built-in scripts from script_library to builtin_script_catalogue
-- Built-in scripts have is_builtin = true and tenant_id IS NULL
INSERT INTO builtin_script_catalogue (id, name, description, script_type, content, content_sha256, params_schema, version, created_by, created_at)
SELECT
  sl.id,
  sl.name,
  sl.description,
  sl.script_type,
  sv.content,
  sv.content_sha256,
  sv.params_schema,
  sv.version,
  sv.created_by,
  sv.created_at
FROM script_library sl
JOIN script_versions sv ON sv.script_id = sl.id
WHERE sl.is_builtin = true
  AND sv.version = (SELECT max(version) FROM script_versions WHERE script_id = sl.id);

-- Also migrate all versions of built-in scripts
INSERT INTO builtin_script_versions (id, catalogue_id, version, content, content_sha256, params_schema, created_by, created_at)
SELECT
  sv.id,
  sl.id,
  sv.version,
  sv.content,
  sv.content_sha256,
  sv.params_schema,
  sv.created_by,
  sv.created_at
FROM script_versions sv
JOIN script_library sl ON sl.id = sv.script_id
WHERE sl.is_builtin = true;

-- 4. Prepare script_executions for built-in script support BEFORE deleting built-in scripts
-- Make script_id nullable so we can reference builtin_script_catalogue instead
ALTER TABLE script_executions ALTER COLUMN script_id DROP NOT NULL;

-- Add builtin_catalogue_id column referencing the built-in catalogue
ALTER TABLE script_executions
  ADD COLUMN builtin_catalogue_id uuid REFERENCES builtin_script_catalogue(id) ON DELETE CASCADE;

-- Add CHECK constraint: exactly one of script_id or builtin_catalogue_id must be non-null
ALTER TABLE script_executions
  ADD CONSTRAINT script_executions_one_script_ref CHECK (
    (script_id IS NOT NULL AND builtin_catalogue_id IS NULL)
    OR (script_id IS NULL AND builtin_catalogue_id IS NOT NULL)
  );

-- Migrate existing built-in script_executions rows to use builtin_catalogue_id
UPDATE script_executions se
SET builtin_catalogue_id = sl.id,
    script_id = NULL
FROM script_library sl
WHERE se.script_id = sl.id
  AND sl.is_builtin = true;

-- 5. Remove built-in scripts from script_library and script_versions
-- Now safe because script_executions no longer cascades from script_library for built-ins
DELETE FROM script_versions WHERE script_id IN (SELECT id FROM script_library WHERE is_builtin = true);
DELETE FROM script_library WHERE is_builtin = true;

-- 6. Make tenant_id NOT NULL in script_library (now only custom scripts remain)
ALTER TABLE script_library ALTER COLUMN tenant_id SET NOT NULL;

-- 7. Add UNIQUE (tenant_id, id) to script_library
ALTER TABLE script_library ADD CONSTRAINT script_library_tenant_id_key UNIQUE (tenant_id, id);

-- 8. Make tenant_id NOT NULL in script_versions (now only custom scripts remain)
ALTER TABLE script_versions ALTER COLUMN tenant_id SET NOT NULL;

-- 9. Add UNIQUE (tenant_id, id) to script_versions
ALTER TABLE script_versions ADD CONSTRAINT script_versions_tenant_id_key UNIQUE (tenant_id, id);

-- 10. Change FKs to composite
-- script_versions.script_id -> script_library (tenant_id, id)
ALTER TABLE script_versions DROP CONSTRAINT IF EXISTS script_versions_script_id_fkey;
ALTER TABLE script_versions ADD CONSTRAINT script_versions_script_fk
    FOREIGN KEY (tenant_id, script_id) REFERENCES script_library (tenant_id, id) ON DELETE CASCADE;

-- script_executions.script_id -> script_library (tenant_id, id) - now nullable, only for custom scripts
ALTER TABLE script_executions DROP CONSTRAINT IF EXISTS script_executions_script_id_fkey;
ALTER TABLE script_executions ADD CONSTRAINT script_executions_script_fk
    FOREIGN KEY (tenant_id, script_id) REFERENCES script_library (tenant_id, id) ON DELETE CASCADE;

-- script_executions.(script_id, script_version) -> script_versions (script_id, version) - for custom scripts
ALTER TABLE script_executions DROP CONSTRAINT IF EXISTS script_executions_script_id_script_version_fkey;
ALTER TABLE script_executions ADD CONSTRAINT script_executions_version_fk
    FOREIGN KEY (script_id, script_version) REFERENCES script_versions (script_id, version) ON DELETE CASCADE;

-- script_executions.builtin_catalogue_id -> builtin_script_catalogue (id) - for built-in scripts
ALTER TABLE script_executions ADD CONSTRAINT script_executions_builtin_fk
    FOREIGN KEY (builtin_catalogue_id) REFERENCES builtin_script_catalogue (id) ON DELETE CASCADE;

-- 11. Update RLS policies to use standard ruru_tenant_isolation (no more OR is_builtin)
-- script_library
DROP POLICY IF EXISTS ruru_tenant_isolation ON script_library;
CREATE POLICY ruru_tenant_isolation ON script_library
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- script_versions
DROP POLICY IF EXISTS ruru_tenant_isolation ON script_versions;
CREATE POLICY ruru_tenant_isolation ON script_versions
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 12. Built-in catalogue tables: installation-scoped, read-only for ruru_app
-- No RLS needed since they're not tenant-scoped
ALTER TABLE builtin_script_catalogue ENABLE ROW LEVEL SECURITY;
ALTER TABLE builtin_script_catalogue FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_installation_read ON builtin_script_catalogue
  USING (current_setting('ruru.installation_admin', true) = 'on')
  WITH CHECK (false); -- ruru_app can only SELECT, never INSERT/UPDATE/DELETE

ALTER TABLE builtin_script_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE builtin_script_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_installation_read ON builtin_script_versions
  USING (current_setting('ruru.installation_admin', true) = 'on')
  WITH CHECK (false); -- ruru_app can only SELECT

-- Grant SELECT only to ruru_app on built-in tables
GRANT SELECT ON builtin_script_catalogue TO ruru_app;
GRANT SELECT ON builtin_script_versions TO ruru_app;

-- Grant full access on tenant script tables
GRANT SELECT, INSERT, UPDATE, DELETE ON script_library TO ruru_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON script_versions TO ruru_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON script_executions TO ruru_app;

COMMIT;