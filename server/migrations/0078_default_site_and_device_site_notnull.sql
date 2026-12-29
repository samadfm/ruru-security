-- SPDX-License-Identifier: AGPL-3.0-only
-- ADR-048 Step 2:
-- 1. Optional site_id on enrollment_tokens so a token may target a specific Site.
-- 2. Update ruru_consume_enrollment_token to return site_id alongside tenant_id and group_id.
-- 3. Enforce non-null site_id on all new active/pending device rows using CHECK ... NOT VALID
--    so historical rows are never rewritten.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE enrollment_tokens
  ADD COLUMN IF NOT EXISTS site_id uuid;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'enrollment_tokens_same_tenant_site_fk'
  ) THEN
    ALTER TABLE enrollment_tokens
      ADD CONSTRAINT enrollment_tokens_same_tenant_site_fk
      FOREIGN KEY (tenant_id, site_id)
      REFERENCES client_sites (tenant_id, id)
      ON DELETE SET NULL (site_id);
  END IF;
END $$;

DROP FUNCTION IF EXISTS ruru_consume_enrollment_token(bytea, timestamptz);

CREATE FUNCTION ruru_consume_enrollment_token(h bytea, at timestamptz)
RETURNS TABLE (tenant_id uuid, group_id uuid, site_id uuid, require_approval boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  t   uuid;
  old text := current_setting('ruru.tenant_ids', true);
BEGIN
  IF h IS NULL OR length(h) <> 32 THEN
    RETURN;
  END IF;
  SELECT i.tenant_id INTO t FROM enrollment_token_index i WHERE i.token_hash = h;
  IF t IS NULL THEN
    RETURN;
  END IF;
  PERFORM set_config('ruru.tenant_ids', t::text, true);
  RETURN QUERY
    UPDATE enrollment_tokens e SET uses = e.uses + 1
     WHERE e.token_hash = h AND e.tenant_id = t AND e.revoked_at IS NULL
       AND e.expires_at > at AND e.uses < e.max_uses
    RETURNING e.tenant_id, e.group_id, e.site_id, e.require_approval;
  PERFORM set_config('ruru.tenant_ids', COALESCE(old, ''), true);
END $$;

REVOKE ALL ON FUNCTION ruru_consume_enrollment_token(bytea, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_consume_enrollment_token(bytea, timestamptz) TO ruru_app;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'devices_site_id_not_null'
  ) THEN
    ALTER TABLE devices
      ADD CONSTRAINT devices_site_id_not_null
      CHECK (status = 'revoked' OR site_id IS NOT NULL) NOT VALID;
  END IF;
END $$;

COMMIT;
