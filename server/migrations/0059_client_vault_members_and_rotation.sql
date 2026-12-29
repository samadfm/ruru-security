-- SPDX-License-Identifier: AGPL-3.0-only
-- Client vault members table and CVK rotation audit (B-060 extension)
-- Run as ruru_owner after 0058.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Create client_vault_members table to track members of a Client vault
-- Each member has their X25519 public key and the CVK wrapped for them
CREATE TABLE client_vault_members (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    client_vault_id         uuid NOT NULL REFERENCES client_vault_headers(id) ON DELETE CASCADE,
    user_id                 uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    x25519_pubkey           bytea NOT NULL CHECK (octet_length(x25519_pubkey) = 32),
    wrapped_cvk             bytea NOT NULL CHECK (octet_length(wrapped_cvk) BETWEEN 48 AND 256),
    cvk_wrap_nonce          bytea NOT NULL CHECK (octet_length(cvk_wrap_nonce) = 24),
    added_by                uuid NOT NULL REFERENCES admins(id),
    added_at                timestamptz NOT NULL DEFAULT now(),
    removed_at              timestamptz,
    removed_by              uuid REFERENCES admins(id),
    CONSTRAINT client_vault_members_unique_vault_user UNIQUE (client_vault_id, user_id)
);

CREATE INDEX idx_client_vault_members_tenant ON client_vault_members (tenant_id);
CREATE INDEX idx_client_vault_members_vault ON client_vault_members (client_vault_id);
CREATE INDEX idx_client_vault_members_user ON client_vault_members (user_id);

ALTER TABLE client_vault_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_vault_members FORCE ROW LEVEL SECURITY;

CREATE POLICY ruru_tenant_isolation ON client_vault_members
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 2. Add CVK rotation audit table
CREATE TABLE client_vault_cvk_rotations (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    client_vault_id         uuid NOT NULL REFERENCES client_vault_headers(id) ON DELETE CASCADE,
    rotated_by              uuid NOT NULL REFERENCES admins(id),
    rotated_at              timestamptz NOT NULL DEFAULT now(),
    removed_user_id         uuid REFERENCES admins(id),
    previous_sync_version   bigint NOT NULL,
    new_sync_version        bigint NOT NULL,
    reencrypted_item_count  int NOT NULL CHECK (reencrypted_item_count >= 0),
    member_count            int NOT NULL CHECK (member_count >= 1)
);

CREATE INDEX idx_client_vault_cvk_rotations_tenant ON client_vault_cvk_rotations (tenant_id);
CREATE INDEX idx_client_vault_cvk_rotations_vault ON client_vault_cvk_rotations (client_vault_id);

ALTER TABLE client_vault_cvk_rotations ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_vault_cvk_rotations FORCE ROW LEVEL SECURITY;

CREATE POLICY ruru_tenant_isolation ON client_vault_cvk_rotations
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 3. Grant permissions
GRANT SELECT, INSERT, UPDATE, DELETE ON
    client_vault_members,
    client_vault_cvk_rotations
TO ruru_app;

-- 4. Add member_count and removed_member_user_id to client_vault_headers for quick access
-- (These are denormalized for performance but not required for correctness)
ALTER TABLE client_vault_headers
    ADD COLUMN IF NOT EXISTS member_count int NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS last_rotated_by uuid REFERENCES admins(id),
    ADD COLUMN IF NOT EXISTS last_rotated_at timestamptz;

COMMIT;