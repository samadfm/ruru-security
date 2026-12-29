-- SPDX-License-Identifier: AGPL-3.0-only
-- B-017: Signed remote commands, pinned root authenticators (public keys only),
-- root-signed admin delegations, per-device execution results, and signed CRLs.
-- Tenant-scoped tables (signed_commands, command_results) enforce FORCE ROW LEVEL SECURITY.

BEGIN;

CREATE TABLE root_authenticators (
  key_id          text PRIMARY KEY CHECK (length(key_id) BETWEEN 1 AND 256),
  admin_id        uuid REFERENCES admins(id) ON DELETE SET NULL,
  algorithm       text NOT NULL CHECK (algorithm IN ('ES256', 'Ed25519')),
  public_key_spki text NOT NULL CHECK (length(public_key_spki) BETWEEN 32 AND 512),
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE command_delegations (
  delegation_id   uuid PRIMARY KEY,
  admin_id        uuid REFERENCES admins(id) ON DELETE SET NULL,
  key_id          text NOT NULL CHECK (length(key_id) BETWEEN 1 AND 256),
  record_json     jsonb NOT NULL,
  expires_at      timestamptz NOT NULL,
  revoked         boolean NOT NULL DEFAULT false,
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX command_delegations_key_id ON command_delegations (key_id);

CREATE TABLE signed_commands (
  command_id          uuid PRIMARY KEY,
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  action              text NOT NULL CHECK (length(action) BETWEEN 1 AND 64),
  targets             text[] NOT NULL CHECK (cardinality(targets) BETWEEN 1 AND 1000),
  envelope_json       jsonb NOT NULL,
  signatures_json     jsonb NOT NULL DEFAULT '[]'::jsonb,
  required_signatures int NOT NULL DEFAULT 1 CHECK (required_signatures BETWEEN 1 AND 5),
  status              text NOT NULL DEFAULT 'pending_signatures'
                        CHECK (status IN ('pending_signatures', 'ready', 'completed', 'cancelled', 'expired')),
  created_by          uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  expires_at          timestamptz NOT NULL
);

CREATE INDEX signed_commands_tenant_status ON signed_commands (tenant_id, status, created_at DESC);

ALTER TABLE signed_commands ENABLE ROW LEVEL SECURITY;
ALTER TABLE signed_commands FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON signed_commands
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

CREATE TABLE command_results (
  command_id  uuid NOT NULL REFERENCES signed_commands(command_id) ON DELETE CASCADE,
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id   uuid NOT NULL,
  status      text NOT NULL CHECK (status IN ('executed', 'refused', 'failed')),
  detail      text NOT NULL DEFAULT '' CHECK (length(detail) <= 4000),
  reported_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (command_id, device_id)
);

CREATE INDEX command_results_tenant_device ON command_results (tenant_id, device_id, reported_at DESC);

ALTER TABLE command_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE command_results FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON command_results
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

CREATE TABLE command_revocations (
  crl_version  bigint PRIMARY KEY CHECK (crl_version >= 1),
  crl_json     jsonb NOT NULL,
  published_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON
  root_authenticators,
  command_delegations,
  signed_commands,
  command_results,
  command_revocations
TO ruru_app;

COMMIT;
