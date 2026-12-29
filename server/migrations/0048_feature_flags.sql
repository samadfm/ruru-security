-- SPDX-License-Identifier: AGPL-3.0-only
-- Installation level feature flags for Preview and Beta features.
-- Changeable only by the Owner with WebAuthn step-up and audited.
-- Default for all flags is off.

BEGIN;

CREATE TABLE feature_flags (
  id            boolean PRIMARY KEY DEFAULT true CHECK (id),  -- exactly 1 row
  vault_enabled              boolean NOT NULL DEFAULT false,
  ransomware_restore_enabled boolean NOT NULL DEFAULT false,
  software_install_enabled   boolean NOT NULL DEFAULT false,
  application_control_enabled boolean NOT NULL DEFAULT false,
  mac_agent_enrollment_enabled boolean NOT NULL DEFAULT false,
  updated_at                 timestamptz NOT NULL DEFAULT now(),
  updated_by                 uuid REFERENCES admins(id) ON DELETE SET NULL
);
ALTER TABLE feature_flags ENABLE ROW LEVEL SECURITY;
ALTER TABLE feature_flags FORCE ROW LEVEL SECURITY;
CREATE POLICY feature_flags_access ON feature_flags
  USING (current_setting('ruru.installation_admin', true) = 'on')
  WITH CHECK (current_setting('ruru.installation_admin', true) = 'on');

-- Seed the single row as installation admin so the forced RLS policy allows it.
SELECT set_config('ruru.installation_admin', 'on', true);
INSERT INTO feature_flags (id) VALUES (true);

GRANT SELECT, UPDATE ON feature_flags TO ruru_app;

COMMIT;