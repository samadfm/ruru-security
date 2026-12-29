-- SPDX-License-Identifier: AGPL-3.0-only
-- Public Home sign up setting (B-063). Off by default: the Owner switches it
-- on in Settings, requiring WebAuthn step-up. When off, the Home sign up API
-- routes return 404. Changeable by the Owner only, audited like other feature
-- flags (feature_flags table is installation-scoped, FORCE ROW LEVEL SECURITY).

BEGIN;

ALTER TABLE feature_flags
  ADD COLUMN home_signup_enabled boolean NOT NULL DEFAULT false;

COMMIT;
