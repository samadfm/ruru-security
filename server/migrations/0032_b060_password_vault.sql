-- SPDX-License-Identifier: AGPL-3.0-only
-- B-060: Zero knowledge password vault for business users.
-- Run as ruru_owner after 0031.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Vault headers (one per user for personal vault, one per tenant for shared vault)
CREATE TABLE vault_headers (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id             uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    tenant_id_shared    uuid REFERENCES tenants(id) ON DELETE CASCADE, -- NULL for personal vault
    device_key_id       text NOT NULL CHECK (length(device_key_id) BETWEEN 1 AND 128),
    argon2_params       jsonb NOT NULL,
    master_key_salt     bytea NOT NULL CHECK (octet_length(master_key_salt) = 32),
    vek_nonce           bytea NOT NULL CHECK (octet_length(vek_nonce) = 24),
    wrapped_vek         bytea NOT NULL CHECK (octet_length(wrapped_vek) BETWEEN 48 AND 256),
    recovery_wrapped_vek bytea CHECK (recovery_wrapped_vek IS NULL OR octet_length(recovery_wrapped_vek) BETWEEN 48 AND 256),
    wrapped_cvks        jsonb NOT NULL DEFAULT '{}'::jsonb, -- member_user_id -> wrapped_cvk (shared vaults only)
    sync_version        bigint NOT NULL DEFAULT 0,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT vault_headers_unique_user_tenant UNIQUE (user_id, tenant_id_shared)
);

CREATE INDEX idx_vault_headers_tenant_user ON vault_headers (tenant_id, user_id);
CREATE INDEX idx_vault_headers_tenant_shared ON vault_headers (tenant_id, tenant_id_shared) WHERE tenant_id_shared IS NOT NULL;

ALTER TABLE vault_headers ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_headers FORCE ROW LEVEL SECURITY;

-- Standard tenant isolation; per-user filtering done in application queries
CREATE POLICY ruru_tenant_isolation ON vault_headers
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 2. Vault items (encrypted items belonging to a vault header)
CREATE TABLE vault_items (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    vault_header_id uuid NOT NULL REFERENCES vault_headers(id) ON DELETE CASCADE,
    user_id         uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    type            text NOT NULL CHECK (type IN ('password', 'note', 'card', 'identity', 'totp')),
    title           text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    ciphertext      bytea NOT NULL CHECK (octet_length(ciphertext) <= 65536),
    nonce           bytea NOT NULL CHECK (octet_length(nonce) = 24),
    wrapped_key     bytea NOT NULL CHECK (octet_length(wrapped_key) BETWEEN 48 AND 256),
    sync_version    bigint NOT NULL DEFAULT 0,
    deleted_at      timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_vault_items_header ON vault_items (vault_header_id);
CREATE INDEX idx_vault_items_user ON vault_items (tenant_id, user_id);
CREATE INDEX idx_vault_items_sync ON vault_items (sync_version);

ALTER TABLE vault_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_items FORCE ROW LEVEL SECURITY;

-- Standard tenant isolation; per-user filtering done in application queries
CREATE POLICY ruru_tenant_isolation ON vault_items
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 3. Vault sync cursor (tracks last sync per device for conflict detection)
CREATE TABLE vault_sync_cursors (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id         uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    device_id       uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    vault_header_id uuid NOT NULL REFERENCES vault_headers(id) ON DELETE CASCADE,
    last_sync_version bigint NOT NULL DEFAULT 0,
    last_sync_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT vault_sync_cursors_unique UNIQUE (user_id, device_id, vault_header_id)
);

CREATE INDEX idx_vault_sync_cursors_user_device ON vault_sync_cursors (user_id, device_id);

ALTER TABLE vault_sync_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_sync_cursors FORCE ROW LEVEL SECURITY;

-- Standard tenant isolation; per-user filtering done in application queries
CREATE POLICY ruru_tenant_isolation ON vault_sync_cursors
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON
    vault_headers,
    vault_items,
    vault_sync_cursors
TO ruru_app;

COMMIT;