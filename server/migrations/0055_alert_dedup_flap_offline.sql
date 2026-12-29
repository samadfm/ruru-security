-- SPDX-License-Identifier: AGPL-3.0-only
-- Alert deduplication, offline grace period, and flap suppression.
-- All tables enforce FORCE ROW LEVEL SECURITY with tenant_id.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Add cooldown_minutes to alert_rules for deduplication window (default 60 minutes)
ALTER TABLE alert_rules ADD COLUMN cooldown_minutes int NOT NULL DEFAULT 60 CHECK (cooldown_minutes BETWEEN 1 AND 10080);

-- Add offline_grace_minutes to template_monitors for offline monitor kind (default 10 minutes)
ALTER TABLE template_monitors ADD COLUMN offline_grace_minutes int CHECK (offline_grace_minutes IS NULL OR (offline_grace_minutes BETWEEN 1 AND 1440));

-- Add flap tracking columns to alert_rule_matches
-- flap_count: number of state transitions (firing <-> resolved) in the flap window
-- flap_window_start: start of the current flap detection window
-- flap_suppressed_until: if flapping detected, hold alerts until this time
ALTER TABLE alert_rule_matches ADD COLUMN flap_count int NOT NULL DEFAULT 0 CHECK (flap_count >= 0);
ALTER TABLE alert_rule_matches ADD COLUMN flap_window_start timestamptz;
ALTER TABLE alert_rule_matches ADD COLUMN flap_suppressed_until timestamptz;
ALTER TABLE alert_rule_matches ADD COLUMN last_state text CHECK (last_state IN ('firing', 'resolved'));

-- Add index for flap suppression queries
CREATE INDEX alert_rule_matches_flap ON alert_rule_matches (tenant_id, flap_suppressed_until) WHERE flap_suppressed_until IS NOT NULL;

-- Add index for cooldown queries
CREATE INDEX alert_rule_matches_cooldown ON alert_rule_matches (tenant_id, last_fired_at) WHERE status = 'firing';

GRANT SELECT, INSERT, UPDATE, DELETE ON
  alert_rules,
  template_monitors,
  alert_rule_matches
TO ruru_app;

COMMIT;