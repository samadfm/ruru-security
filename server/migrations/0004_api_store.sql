-- SPDX-License-Identifier: AGPL-3.0-only
-- T-085 persistence: columns used by the REST API store (internal/server/api
-- PgStore), plus 2 narrow lookups that row level security would otherwise
-- block. Run as ruru_owner after 0003.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE installation ADD COLUMN server_addrs text[] NOT NULL DEFAULT ARRAY[]::text[];
-- The single installation row is created here; ruru_app may only update it.
INSERT INTO installation (id, name) VALUES (true, 'Ruru Server') ON CONFLICT (id) DO NOTHING;

ALTER TABLE tenants
  ADD COLUMN contact_email   text NOT NULL DEFAULT '' CHECK (length(contact_email) <= 254),
  ADD COLUMN is_self         boolean NOT NULL DEFAULT false,
  ADD COLUMN plan            text NOT NULL DEFAULT 'standard' CHECK (length(plan) <= 32),
  ADD COLUMN default_modules jsonb NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE enrollment_tokens
  ADD COLUMN label text NOT NULL DEFAULT '' CHECK (length(label) <= 128);

ALTER TABLE devices
  ADD COLUMN os_name         text NOT NULL DEFAULT '' CHECK (length(os_name) <= 128),
  ADD COLUMN modules         jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN snapshot        jsonb NOT NULL DEFAULT '{}'::jsonb,   -- defender and disks, display only
  ADD COLUMN pending_updates integer NOT NULL DEFAULT 0 CHECK (pending_updates BETWEEN 0 AND 100000),
  ADD COLUMN cert_serial     text CHECK (length(cert_serial) <= 64),
  ADD COLUMN cert_not_after  timestamptz;
ALTER TABLE devices DROP CONSTRAINT devices_status_check;
ALTER TABLE devices ADD CONSTRAINT devices_status_check CHECK (status IN ('pending','active','isolated','revoked'));

ALTER TABLE alerts
  ADD COLUMN category text NOT NULL DEFAULT '' CHECK (length(category) <= 64);

-- Installation level email settings (Clients never configure email, ADR-034).
-- The password is sealed by the Server with its master key before it is stored.
CREATE TABLE smtp_settings (
  id          boolean PRIMARY KEY DEFAULT true CHECK (id),
  settings    jsonb NOT NULL,
  password_ct bytea,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT, UPDATE ON smtp_settings TO ruru_app;

-- 1. All tenant ids, for MSP scope admins. RLS on tenants hides rows unless
-- their ids are already in context, so a registry without RLS is kept by a
-- trigger. ruru_app can only call the function, never touch the table.
CREATE TABLE tenant_registry (id uuid PRIMARY KEY);
REVOKE ALL ON tenant_registry FROM PUBLIC;

CREATE OR REPLACE FUNCTION ruru_register_tenant() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO tenant_registry (id) VALUES (NEW.id) ON CONFLICT DO NOTHING;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION ruru_register_tenant() FROM PUBLIC;
CREATE TRIGGER tenants_register AFTER INSERT ON tenants
  FOR EACH ROW EXECUTE FUNCTION ruru_register_tenant();

CREATE OR REPLACE FUNCTION ruru_all_tenant_ids() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT id FROM tenant_registry ORDER BY id
$$;
REVOKE ALL ON FUNCTION ruru_all_tenant_ids() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_all_tenant_ids() TO ruru_app;

-- 2. Enrollment: an agent presents only a token, so the tenant is unknown
-- until the token is found. A private index maps token hash to tenant; the
-- consume function sets that 1 tenant as context, spends 1 use atomically
-- and restores the previous context.
CREATE TABLE enrollment_token_index (
  token_hash bytea PRIMARY KEY,
  tenant_id  uuid NOT NULL
);
REVOKE ALL ON enrollment_token_index FROM PUBLIC;

CREATE OR REPLACE FUNCTION ruru_index_enrollment_token() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO enrollment_token_index (token_hash, tenant_id) VALUES (NEW.token_hash, NEW.tenant_id);
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION ruru_index_enrollment_token() FROM PUBLIC;
CREATE TRIGGER enrollment_tokens_index AFTER INSERT ON enrollment_tokens
  FOR EACH ROW EXECUTE FUNCTION ruru_index_enrollment_token();

CREATE OR REPLACE FUNCTION ruru_consume_enrollment_token(h bytea, at timestamptz)
RETURNS TABLE (tenant_id uuid, group_id uuid, require_approval boolean)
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
    RETURNING e.tenant_id, e.group_id, e.require_approval;
  PERFORM set_config('ruru.tenant_ids', COALESCE(old, ''), true);
END $$;
REVOKE ALL ON FUNCTION ruru_consume_enrollment_token(bytea, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_consume_enrollment_token(bytea, timestamptz) TO ruru_app;

COMMIT;
