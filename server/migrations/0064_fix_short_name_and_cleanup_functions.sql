-- SPDX-License-Identifier: AGPL-3.0-only
-- Fix ruru_generate_unique_short_name to use ruru_all_tenant_ids helper pattern
-- Fix ruru_cleanup_web_blocks_30d and ruru_process_account_deletions_30d to load tenant IDs

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- ============================================================
-- 1. Fix ruru_generate_unique_short_name to check existence using ruru.tenant_ids pattern
-- ============================================================

CREATE OR REPLACE FUNCTION ruru_generate_unique_short_name(
  p_name text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  base text;
  candidate text;
  suffix text;
  attempt integer := 0;
  tenant_ids_text text;
  old_tenants text;
BEGIN
  base := regexp_replace(regexp_replace(lower(p_name), '\s+', '-', 'g'), '[^a-z0-9-]', '', 'g');
  base := trim(both '-' from base);
  IF length(base) > 50 THEN
    base := substr(base, 1, 50);
  END IF;
  IF base = '' THEN
    base := 'family';
  END IF;

  old_tenants := COALESCE(current_setting('ruru.tenant_ids', true), '');
  -- Load all tenant IDs into ruru.tenant_ids for RLS-compliant existence checks
  SELECT set_config(
    'ruru.tenant_ids',
    COALESCE((SELECT string_agg(t::text, ',') FROM ruru_all_tenant_ids() AS t), ''),
    true
  ) INTO tenant_ids_text;

  LOOP
    EXIT WHEN attempt >= 10;
    suffix := encode(gen_random_bytes(4), 'hex');
    candidate := base || '-' || suffix;
    IF NOT EXISTS (SELECT 1 FROM tenants WHERE short_name = candidate) THEN
      PERFORM set_config('ruru.tenant_ids', old_tenants, true);
      RETURN candidate;
    END IF;
    attempt := attempt + 1;
  END LOOP;

  -- Fallback: use longer suffix
  suffix := encode(gen_random_bytes(8), 'hex');
  candidate := base || '-' || suffix;
  PERFORM set_config('ruru.tenant_ids', old_tenants, true);
  RETURN candidate;
END $$;

REVOKE ALL ON FUNCTION ruru_generate_unique_short_name(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_generate_unique_short_name(text) TO ruru_app;

-- ============================================================
-- 2. Fix ruru_cleanup_web_blocks_30d to load tenant IDs at start
-- ============================================================

CREATE OR REPLACE FUNCTION ruru_cleanup_web_blocks_30d()
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  deleted_count bigint;
  tenant_ids_text text;
  old_tenants text := COALESCE(current_setting('ruru.tenant_ids', true), '');
BEGIN
  IF current_setting('ruru.installation_admin', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'insufficient_privilege';
  END IF;
  -- Load all tenant IDs into ruru.tenant_ids for RLS-compliant operations
  SELECT set_config(
    'ruru.tenant_ids',
    COALESCE((SELECT string_agg(t::text, ',') FROM ruru_all_tenant_ids() AS t), ''),
    true
  ) INTO tenant_ids_text;

  -- web_access_requests from B-036/B-043 are already scoped to kids profiles via web policy
  -- Delete acknowledged/declined/expired requests older than 30 days
  DELETE FROM web_access_requests
  WHERE status IN ('approved', 'declined', 'expired')
    AND created_at < now() - interval '30 days'
    AND tenant_id IN (SELECT id FROM tenants WHERE edition = 'home');
  GET DIAGNOSTICS deleted_count = ROW_COUNT;

  PERFORM set_config('ruru.tenant_ids', old_tenants, true);
  RETURN deleted_count;
END $$;

REVOKE ALL ON FUNCTION ruru_cleanup_web_blocks_30d() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_cleanup_web_blocks_30d() TO ruru_app;

-- ============================================================
-- 3. Fix ruru_process_account_deletions_30d to load tenant IDs at start
-- ============================================================

CREATE OR REPLACE FUNCTION ruru_process_account_deletions_30d()
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  rec record;
  row_cnt bigint := 0;
  deleted_count bigint := 0;
  tenant_ids_text text;
  old_tenants text := COALESCE(current_setting('ruru.tenant_ids', true), '');
BEGIN
  IF current_setting('ruru.installation_admin', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'insufficient_privilege';
  END IF;
  -- Load all tenant IDs into ruru.tenant_ids for RLS-compliant operations
  SELECT set_config(
    'ruru.tenant_ids',
    COALESCE((SELECT string_agg(t::text, ',') FROM ruru_all_tenant_ids() AS t), ''),
    true
  ) INTO tenant_ids_text;

  FOR rec IN
    SELECT id, tenant_id FROM account_deletion_requests
    WHERE status = 'confirmed'
      AND scheduled_erasure_at <= now()
  LOOP
    -- Hard delete the Home tenant and all its data (CASCADE via FKs)
    DELETE FROM tenants WHERE id = rec.tenant_id AND edition = 'home';
    GET DIAGNOSTICS row_cnt = ROW_COUNT;
    IF row_cnt > 0 THEN
      DELETE FROM tenant_registry WHERE id = rec.tenant_id;
      deleted_count := deleted_count + row_cnt;
    END IF;

    UPDATE account_deletion_requests
      SET status = 'completed', completed_at = now()
      WHERE id = rec.id;
  END LOOP;

  PERFORM set_config('ruru.tenant_ids', old_tenants, true);
  RETURN deleted_count;
END $$;

REVOKE ALL ON FUNCTION ruru_process_account_deletions_30d() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_process_account_deletions_30d() TO ruru_app;

COMMIT;