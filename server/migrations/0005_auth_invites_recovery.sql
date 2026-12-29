-- SPDX-License-Identifier: AGPL-3.0-only
-- T-063d: PostgreSQL persistence for installation-level authentication
-- (admins, passkeys, sessions, invites, and single-use Owner recovery codes).
-- Only cryptographic hashes of tokens and recovery codes are ever stored.
-- Run as ruru_owner after 0004.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Extend admins for passkey-only accounts, explicit roles, tenant assignments,
-- instant session invalidation (session_version), and MFA re-enrollment flags.
ALTER TABLE admins ALTER COLUMN password_hash SET DEFAULT '';
ALTER TABLE admins
  ADD COLUMN role            text    NOT NULL DEFAULT 'viewer'
    CHECK (role IN ('owner','msp_admin','client_admin','analyst','viewer')),
  ADD COLUMN tenant_ids      text[]  NOT NULL DEFAULT ARRAY[]::text[],
  ADD COLUMN session_version bigint  NOT NULL DEFAULT 1 CHECK (session_version >= 1),
  ADD COLUMN must_reenrol_mfa boolean NOT NULL DEFAULT false;

-- Enforce at most 1 installation Owner at the database level.
CREATE UNIQUE INDEX admins_single_owner_idx ON admins (is_owner) WHERE is_owner = true;

-- Extend admin_mfa to store the COSE algorithm identifier for WebAuthn keys.
ALTER TABLE admin_mfa
  ADD COLUMN alg integer NOT NULL DEFAULT -7;
CREATE UNIQUE INDEX admin_mfa_admin_cred_idx
  ON admin_mfa (admin_id, credential_id)
  WHERE credential_id IS NOT NULL;

-- Extend admin_sessions with stable session ID, session_version pinning,
-- per-session CSRF secret, idle tracking, fresh WebAuthn timestamp, and revoke flag.
ALTER TABLE admin_sessions
  ADD COLUMN id                uuid        NOT NULL DEFAULT gen_random_uuid(),
  ADD COLUMN session_version   bigint      NOT NULL DEFAULT 1 CHECK (session_version >= 1),
  ADD COLUMN csrf_secret       bytea       NOT NULL DEFAULT ''::bytea,
  ADD COLUMN last_seen_at      timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN fresh_webauthn_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN source_ip         text        NOT NULL DEFAULT '' CHECK (length(source_ip) <= 64),
  ADD COLUMN revoked           boolean     NOT NULL DEFAULT false;

CREATE UNIQUE INDEX admin_sessions_id_idx ON admin_sessions (id);
CREATE INDEX admin_sessions_admin_idx ON admin_sessions (admin_id, revoked);

-- Single-use 24-hour invites: only the SHA-256 hash of the invite token is stored.
CREATE TABLE admin_invites (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  email       text        NOT NULL CHECK (email = lower(email) AND length(email) <= 254),
  role        text        NOT NULL CHECK (role IN ('msp_admin','client_admin','analyst','viewer')),
  tenant_ids  text[]      NOT NULL DEFAULT ARRAY[]::text[],
  token_hash  bytea       NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  invited_by  uuid        NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz
);
CREATE INDEX admin_invites_email_idx ON admin_invites (email);
GRANT SELECT, INSERT, UPDATE, DELETE ON admin_invites TO ruru_app;

-- Single-use 128-bit Owner recovery codes: only SHA-256 hashes are stored.
CREATE TABLE admin_recovery_codes (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id    uuid        NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  code_hash   bytea       NOT NULL UNIQUE CHECK (length(code_hash) = 32),
  created_at  timestamptz NOT NULL DEFAULT now(),
  used_at     timestamptz
);
CREATE INDEX admin_recovery_codes_admin_idx ON admin_recovery_codes (admin_id, used_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON admin_recovery_codes TO ruru_app;

COMMIT;
