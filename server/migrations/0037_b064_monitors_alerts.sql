-- SPDX-License-Identifier: AGPL-3.0-only
-- B-064: Device monitoring templates and alert routing to email, Teams, Slack, webhooks, and PSA.
-- All tables enforce FORCE ROW LEVEL SECURITY with tenant_id.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Monitor templates define reusable monitoring rules per policy template.
-- Each template can have multiple monitors (offline, disk, cpu, memory, service, failed signins, defender).
CREATE TABLE monitor_templates (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name            text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  description     text NOT NULL DEFAULT '' CHECK (char_length(description) <= 1000),
  is_builtin      boolean NOT NULL DEFAULT false,
  created_by      text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 254),
  created_by_id   uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  version         int NOT NULL DEFAULT 1 CHECK (version >= 1),
  UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX monitor_templates_tenant_lower_name
  ON monitor_templates (tenant_id, lower(btrim(name)));

ALTER TABLE monitor_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE monitor_templates FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON monitor_templates
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Monitors per template: each row is one check type with thresholds.
-- kind: 'offline', 'disk', 'cpu', 'memory', 'service', 'failed_signins', 'defender'
CREATE TABLE template_monitors (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  template_id         uuid NOT NULL REFERENCES monitor_templates(id) ON DELETE CASCADE,
  kind                text NOT NULL CHECK (kind IN ('offline', 'disk', 'cpu', 'memory', 'service', 'failed_signins', 'defender')),
  label               text NOT NULL CHECK (char_length(btrim(label)) BETWEEN 1 AND 128),
  -- offline: minutes
  offline_minutes     int CHECK (offline_minutes IS NULL OR (offline_minutes BETWEEN 1 AND 1440)),
  -- disk: mount path, free percent threshold
  disk_mount          text CHECK (disk_mount IS NULL OR char_length(btrim(disk_mount)) BETWEEN 1 AND 256),
  disk_free_pct       int CHECK (disk_free_pct IS NULL OR (disk_free_pct BETWEEN 1 AND 99)),
  -- cpu: percent threshold, duration minutes
  cpu_pct             int CHECK (cpu_pct IS NULL OR (cpu_pct BETWEEN 1 AND 100)),
  cpu_duration_min    int CHECK (cpu_duration_min IS NULL OR (cpu_duration_min BETWEEN 1 AND 1440)),
  -- memory: percent threshold, duration minutes
  memory_pct          int CHECK (memory_pct IS NULL OR (memory_pct BETWEEN 1 AND 100)),
  memory_duration_min int CHECK (memory_duration_min IS NULL OR (memory_duration_min BETWEEN 1 AND 1440)),
  -- service: service name (Windows service name or systemd unit)
  service_name        text CHECK (service_name IS NULL OR char_length(btrim(service_name)) BETWEEN 1 AND 256),
  -- failed_signins: count, window minutes
  failed_signins_count    int CHECK (failed_signins_count IS NULL OR (failed_signins_count BETWEEN 1 AND 1000)),
  failed_signins_window_m int CHECK (failed_signins_window_m IS NULL OR (failed_signins_window_m BETWEEN 1 AND 1440)),
  -- defender: just enabled flag (no extra params)
  severity            text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')) DEFAULT 'medium',
  enabled             boolean NOT NULL DEFAULT true,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX template_monitors_template ON template_monitors (template_id);

ALTER TABLE template_monitors ENABLE ROW LEVEL SECURITY;
ALTER TABLE template_monitors FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON template_monitors
  USING (template_id IN (SELECT id FROM monitor_templates WHERE tenant_id = ANY (ruru_tenants())))
  WITH CHECK (template_id IN (SELECT id FROM monitor_templates WHERE tenant_id = ANY (ruru_tenants())));

-- Notification channels: email (uses Client recipients), Teams, Slack, generic webhook, PSA (HaloPSA, ConnectWise, Autotask).
-- channel_type: 'email', 'teams', 'slack', 'webhook', 'halopsa', 'connectwise', 'autotask'
CREATE TABLE notification_channels (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  channel_type        text NOT NULL CHECK (channel_type IN ('email', 'teams', 'slack', 'webhook', 'halopsa', 'connectwise', 'autotask')),
  name                text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  -- For email: uses existing client_recipients table (referenced by alert rule)
  -- For teams/slack/webhook: webhook_url (encrypted at rest)
  webhook_url_enc     text CHECK (webhook_url_enc IS NULL OR length(webhook_url_enc) <= 4000),
  -- For PSA: credentials (encrypted at rest) + site/config
  psa_config_enc      text CHECK (psa_config_enc IS NULL OR length(psa_config_enc) <= 8000),
  -- HMAC secret for webhook signing (encrypted at rest)
  hmac_secret_enc     text CHECK (hmac_secret_enc IS NULL OR length(hmac_secret_enc) <= 512),
  enabled             boolean NOT NULL DEFAULT true,
  created_by          text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 254),
  created_by_id       uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX notification_channels_tenant_lower_name
  ON notification_channels (tenant_id, lower(btrim(name)));

ALTER TABLE notification_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_channels FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON notification_channels
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Alert rules: per Client, route specific monitor kinds to notification channels.
-- Links a Client's monitor template version to notification channels with filters.
CREATE TABLE alert_rules (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id             uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  monitor_template_id   uuid NOT NULL REFERENCES monitor_templates(id) ON DELETE RESTRICT,
  template_version      int NOT NULL CHECK (template_version >= 1),
  name                  text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  description           text NOT NULL DEFAULT '' CHECK (char_length(description) <= 1000),
  -- Which monitor kinds this rule applies to (subset of template monitors)
  monitor_kinds         text[] NOT NULL CHECK (cardinality(monitor_kinds) BETWEEN 1 AND 7),
  -- Minimum severity to trigger (low, medium, high, critical)
  min_severity          text NOT NULL CHECK (min_severity IN ('low', 'medium', 'high', 'critical')) DEFAULT 'medium',
  -- Notification channels to use
  channel_ids           uuid[] NOT NULL CHECK (cardinality(channel_ids) BETWEEN 1 AND 20),
  -- For email channel: which recipient IDs (subset of client_recipients)
  email_recipient_ids   uuid[] NOT NULL DEFAULT '{}'::uuid[],
  -- Quiet hours (UTC): suppress alerts during these hours. Both must be set or both NULL.
  quiet_start_utc       time,
  quiet_end_utc         time,
  CHECK ((quiet_start_utc IS NULL) = (quiet_end_utc IS NULL)),
  -- Auto-resolve after N minutes if condition clears (0 = never auto-resolve)
  auto_resolve_minutes  int NOT NULL DEFAULT 0 CHECK (auto_resolve_minutes BETWEEN 0 AND 10080),
  enabled               boolean NOT NULL DEFAULT true,
  created_by            text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 254),
  created_by_id         uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);

CREATE INDEX alert_rules_tenant ON alert_rules (tenant_id);

ALTER TABLE alert_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON alert_rules
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Alert rule matches: tracks which device/monitor triggered an alert rule.
-- Used for deduplication and auto-resolve.
CREATE TABLE alert_rule_matches (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  alert_rule_id        uuid NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
  device_id            uuid NOT NULL,
  monitor_kind         text NOT NULL CHECK (monitor_kind IN ('offline', 'disk', 'cpu', 'memory', 'service', 'failed_signins', 'defender')),
  -- Fingerprint for deduplication (device_id + monitor_kind + key params)
  fingerprint          text NOT NULL CHECK (char_length(fingerprint) BETWEEN 1 AND 512),
  status               text NOT NULL DEFAULT 'firing' CHECK (status IN ('firing', 'resolved', 'suppressed')),
  first_fired_at       timestamptz NOT NULL DEFAULT now(),
  last_fired_at        timestamptz NOT NULL DEFAULT now(),
  resolved_at          timestamptz,
  notified_at          timestamptz,
  fire_count           int NOT NULL DEFAULT 1,
  created_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, alert_rule_id, device_id, fingerprint)
);

CREATE INDEX alert_rule_matches_tenant_rule ON alert_rule_matches (tenant_id, alert_rule_id);
CREATE INDEX alert_rule_matches_fingerprint ON alert_rule_matches (tenant_id, fingerprint);
CREATE INDEX alert_rule_matches_status ON alert_rule_matches (tenant_id, status, last_fired_at DESC);

ALTER TABLE alert_rule_matches ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_rule_matches FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON alert_rule_matches
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Notification deliveries: audit log of every outbound notification sent.
CREATE TABLE notification_deliveries (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  alert_rule_id        uuid NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
  channel_id           uuid NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
  match_id             uuid NOT NULL REFERENCES alert_rule_matches(id) ON DELETE CASCADE,
  channel_type         text NOT NULL CHECK (channel_type IN ('email', 'teams', 'slack', 'webhook', 'halopsa', 'connectwise', 'autotask')),
  status               text NOT NULL CHECK (status IN ('sent', 'failed', 'rate_limited')),
  error_message        text NOT NULL DEFAULT '' CHECK (length(error_message) <= 2000),
  response_status      int,
  response_body        text NOT NULL DEFAULT '' CHECK (length(response_body) <= 4000),
  sent_at              timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, alert_rule_id, channel_id, match_id)
);

CREATE INDEX notification_deliveries_tenant ON notification_deliveries (tenant_id);
CREATE INDEX notification_deliveries_match ON notification_deliveries (match_id);

ALTER TABLE notification_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON notification_deliveries
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- Seed built-in monitor templates (one per tenant, created by SeedBuiltinTemplatesForTenant).
-- These will be created in application code, not in migration.

GRANT SELECT, INSERT, UPDATE, DELETE ON
  monitor_templates,
  template_monitors,
  notification_channels,
  alert_rules,
  alert_rule_matches,
  notification_deliveries
TO ruru_app;

COMMIT;