-- SPDX-License-Identifier: AGPL-3.0-only
-- B-047: Offline-signed agent release catalog and per-Client rollout policy (MSG-0188).
-- agent_releases holds installation-wide verified signed releases (server never
-- signs releases; agents verify signatures independently).
-- client_rollout_policies stores per-Client rollout mode (automatic, pinned, paused)
-- isolated with FORCE ROW LEVEL SECURITY.

BEGIN;

CREATE TABLE agent_releases (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  key_id          text NOT NULL CHECK (length(key_id) BETWEEN 1 AND 64),
  release_counter bigint NOT NULL CHECK (release_counter >= 1),
  version         text NOT NULL CHECK (length(version) BETWEEN 1 AND 64),
  created_at      timestamptz NOT NULL,
  expires_at      timestamptz NOT NULL,
  retire_key_id   text NOT NULL DEFAULT '' CHECK (length(retire_key_id) <= 64),
  manifest_json   bytea NOT NULL,
  manifest_sig    bytea NOT NULL,
  bundle_sha256   text NOT NULL CHECK (length(bundle_sha256) = 64),
  storage_path    text NOT NULL DEFAULT '',
  paused          boolean NOT NULL DEFAULT false,
  uploaded_by     uuid REFERENCES admins(id),
  uploaded_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (key_id, release_counter)
);

CREATE INDEX agent_releases_uploaded_at ON agent_releases (uploaded_at DESC);

CREATE TABLE client_rollout_policies (
  tenant_id         uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  mode              text NOT NULL DEFAULT 'automatic' CHECK (mode IN ('automatic', 'pinned', 'paused')),
  pinned_release_id uuid REFERENCES agent_releases(id) ON DELETE SET NULL,
  updated_by        uuid REFERENCES admins(id),
  updated_at        timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE client_rollout_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_rollout_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_rollout_policies
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON agent_releases, client_rollout_policies TO ruru_app;

COMMIT;
