-- SPDX-License-Identifier: AGPL-3.0-only
-- BitLocker status per drive, recovery key escrow, and enforcement policy.
-- FORCE ROW LEVEL SECURITY on all tenant tables.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- BitLocker status per drive, updated from agent inventory reports.
CREATE TABLE bitlocker_drive_status (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id       uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  mount           text NOT NULL CHECK (char_length(btrim(mount)) BETWEEN 1 AND 8),
  drive_type      text NOT NULL CHECK (drive_type IN ('fixed', 'removable', 'os')),
  protection_status text NOT NULL CHECK (protection_status IN ('on', 'off', 'encrypting', 'decrypting', 'suspended', 'locked', 'unknown')),
  encryption_method text NOT NULL DEFAULT '' CHECK (char_length(encryption_method) <= 32),
  conversion_status text NOT NULL DEFAULT '' CHECK (char_length(conversion_status) <= 32),
  tpm_protector     boolean NOT NULL DEFAULT false,
  key_protector_types text[] NOT NULL DEFAULT '{}'::text[],
  reported_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, device_id, mount)
);

CREATE INDEX bitlocker_drive_status_tenant_device
  ON bitlocker_drive_status (tenant_id, device_id, reported_at DESC);

ALTER TABLE bitlocker_drive_status ENABLE ROW LEVEL SECURITY;
ALTER TABLE bitlocker_drive_status FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON bitlocker_drive_status
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- BitLocker recovery key escrow. Keys are encrypted by the agent to the Client public key
-- before being sent to the server (zero knowledge). The server stores only ciphertext.
CREATE TABLE bitlocker_recovery_keys (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id         uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  mount             text NOT NULL CHECK (char_length(btrim(mount)) BETWEEN 1 AND 8),
  key_id            text NOT NULL CHECK (char_length(key_id) BETWEEN 1 AND 128), -- BitLocker numerical password ID or GUID
  ciphertext        bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 8192),
  nonce             bytea NOT NULL CHECK (octet_length(nonce) = 12), -- XChaCha20Poly1305 nonce
  client_public_key bytea NOT NULL CHECK (octet_length(client_public_key) = 32), -- X25519 public key used for encryption
  escrowed_at       timestamptz NOT NULL DEFAULT now(),
  rotation_due_at   timestamptz,
  UNIQUE (tenant_id, device_id, mount, key_id)
);

CREATE INDEX bitlocker_recovery_keys_tenant_device
  ON bitlocker_recovery_keys (tenant_id, device_id, escrowed_at DESC);

ALTER TABLE bitlocker_recovery_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE bitlocker_recovery_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON bitlocker_recovery_keys
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- BitLocker key access audit: every decryption request is recorded.
CREATE TABLE bitlocker_key_access_audit (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  key_id          uuid NOT NULL REFERENCES bitlocker_recovery_keys(id) ON DELETE CASCADE,
  device_id       uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  admin_id        uuid REFERENCES admins(id) ON DELETE SET NULL,
  admin_email     text NOT NULL CHECK (char_length(admin_email) BETWEEN 1 AND 254),
  reason          text NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 10 AND 1000),
  stepup_verified boolean NOT NULL DEFAULT false,
  accessed_at     timestamptz NOT NULL DEFAULT now(),
  client_ip       inet
);

CREATE INDEX bitlocker_key_access_audit_tenant_key
  ON bitlocker_key_access_audit (tenant_id, key_id, accessed_at DESC);

ALTER TABLE bitlocker_key_access_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE bitlocker_key_access_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON bitlocker_key_access_audit
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- BitLocker policy settings per template version (added to policy_template_versions settings_json).
-- No separate table; the settings are embedded in the policy template JSON.

-- BitLocker enforcement command results (uses existing signed_commands + command_results).
-- The action name is "bitlocker.enable" with params: mount, encryption_method, tpm_required, warning_days.

GRANT SELECT, INSERT, UPDATE, DELETE ON
  bitlocker_drive_status,
  bitlocker_recovery_keys,
  bitlocker_key_access_audit
TO ruru_app;

COMMIT;