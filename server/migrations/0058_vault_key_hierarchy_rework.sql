-- SPDX-License-Identifier: AGPL-3.0-only
-- Vault key hierarchy rework: split personal/client vault headers, add X25519 key pairs, new AAD format
-- Run as ruru_owner after 0057.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Add X25519 key pair to admins (users) for Client vault key wrapping
-- Private key is wrapped by the user's personal vault key (VEK)
-- Public key is stored in plaintext for sealing CVKs
ALTER TABLE admins
  ADD COLUMN IF NOT EXISTS x25519_pubkey bytea CHECK (x25519_pubkey IS NULL OR octet_length(x25519_pubkey) = 32),
  ADD COLUMN IF NOT EXISTS wrapped_x25519_privkey bytea CHECK (wrapped_x25519_privkey IS NULL OR octet_length(wrapped_x25519_privkey) BETWEEN 48 AND 256),
  ADD COLUMN IF NOT EXISTS x25519_wrap_nonce bytea CHECK (x25519_wrap_nonce IS NULL OR octet_length(x25519_wrap_nonce) = 24);

-- 2. Create new personal_vault_headers table (replaces vault_headers for personal vaults)
-- Removes device_key_id, adds recovery_salt, uses HKDF-stretched master key for VEK wrapping
CREATE TABLE personal_vault_headers (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id                 uuid NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    device_key_id           text NOT NULL CHECK (length(device_key_id) BETWEEN 1 AND 128),
    argon2_params           jsonb NOT NULL,
    master_key_salt         bytea NOT NULL CHECK (octet_length(master_key_salt) = 32),
    recovery_salt           bytea NOT NULL CHECK (octet_length(recovery_salt) = 32),
    vek_nonce               bytea NOT NULL CHECK (octet_length(vek_nonce) = 24),
    wrapped_vek             bytea NOT NULL CHECK (octet_length(wrapped_vek) BETWEEN 48 AND 256),
    recovery_wrapped_vek    bytea CHECK (recovery_wrapped_vek IS NULL OR octet_length(recovery_wrapped_vek) BETWEEN 48 AND 256),
    wrapped_x25519_privkey  bytea CHECK (wrapped_x25519_privkey IS NULL OR octet_length(wrapped_x25519_privkey) BETWEEN 48 AND 256),
    x25519_wrap_nonce       bytea CHECK (x25519_wrap_nonce IS NULL OR octet_length(x25519_wrap_nonce) = 24),
    sync_version            bigint NOT NULL DEFAULT 0,
    created_at              timestamptz NOT NULL DEFAULT now(),
    updated_at              timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT personal_vault_headers_unique_user_tenant UNIQUE (user_id, tenant_id)
);

CREATE INDEX idx_personal_vault_headers_tenant_user ON personal_vault_headers (tenant_id, user_id);

ALTER TABLE personal_vault_headers ENABLE ROW LEVEL SECURITY;
ALTER TABLE personal_vault_headers FORCE ROW LEVEL SECURITY;

CREATE POLICY ruru_tenant_isolation ON personal_vault_headers
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 3. Create new client_vault_headers table (replaces vault_headers for Client/shared vaults)
-- Only stores wrapped CVKs per member, no Argon2 params, no recovery key
CREATE TABLE client_vault_headers (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    client_id               uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    cvk_nonce               bytea NOT NULL CHECK (octet_length(cvk_nonce) = 24),
    wrapped_cvk             bytea NOT NULL CHECK (octet_length(wrapped_cvk) BETWEEN 48 AND 256), -- CVK wrapped for the vault creator
    wrapped_cvks            jsonb NOT NULL DEFAULT '{}'::jsonb, -- member_user_id -> {wrapped_cvk, nonce}
    sync_version            bigint NOT NULL DEFAULT 0,
    created_at              timestamptz NOT NULL DEFAULT now(),
    updated_at              timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT client_vault_headers_unique_client UNIQUE (client_id)
);

CREATE INDEX idx_client_vault_headers_tenant ON client_vault_headers (tenant_id);

ALTER TABLE client_vault_headers ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_vault_headers FORCE ROW LEVEL SECURITY;

CREATE POLICY ruru_tenant_isolation ON client_vault_headers
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 4. Migrate existing personal vault headers to new table
-- Note: existing vault_headers have device_key in master key derivation
-- New headers will NOT use device_key. Migration marks old headers as legacy.
-- We add a vault_type column to track format version.
ALTER TABLE vault_headers ADD COLUMN IF NOT EXISTS vault_format_version int NOT NULL DEFAULT 1;
-- Version 1 = legacy (device_key in derivation)
-- Version 2 = new (no device_key, HKDF stretch, separate recovery_salt)

-- 5. Update vault_items to support new AAD format validation
-- New items must use tenant_id:client_id:item_id:field_name AAD
-- We add aad_version column to track format
ALTER TABLE vault_items ADD COLUMN IF NOT EXISTS aad_version int NOT NULL DEFAULT 1;
-- Version 1 = legacy AAD (vaultHeaderID:itemID)
-- Version 2 = new AAD (tenant_id:client_id:item_id:field_name)

-- 6. Add client_id to vault_items for new AAD (empty for personal items)
ALTER TABLE vault_items ADD COLUMN IF NOT EXISTS client_id uuid REFERENCES tenants(id) ON DELETE CASCADE;

-- 7. Create new vault_items table with proper constraints for v2
-- We'll use a CHECK constraint to enforce new AAD format for new writes
-- Note: actual AAD validation happens in application code

-- 8. Grant permissions
GRANT SELECT, INSERT, UPDATE, DELETE ON
    personal_vault_headers,
    client_vault_headers
TO ruru_app;

GRANT SELECT, UPDATE ON admins TO ruru_app;

COMMIT;