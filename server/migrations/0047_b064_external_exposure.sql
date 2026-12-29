-- SPDX-License-Identifier: AGPL-3.0-only
-- B-064 Section 2: External exposure monitoring for Client domains.
-- Verified domains, certificate transparency, DNS/email security, TLS checks, breach connectors.
-- All tables enforce FORCE ROW LEVEL SECURITY with tenant_id.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- 1. Verified domains per Client (MSP proves control via DNS TXT before any lookup)
CREATE TABLE client_domains (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  domain              text NOT NULL CHECK (char_length(btrim(domain)) BETWEEN 1 AND 253),
  -- domain must be a valid FQDN, no wildcards, no IP addresses
  display_name        text NOT NULL DEFAULT '' CHECK (char_length(display_name) <= 128),
  -- verification state machine
  verification_status text NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending', 'verified', 'failed', 'expired')),
  verification_token  text NOT NULL CHECK (char_length(verification_token) BETWEEN 16 AND 64),
  -- the TXT record value the MSP must publish: ruru-verify=<token>
  verified_at         timestamptz,
  verified_by         uuid REFERENCES admins(id) ON DELETE SET NULL,
  last_check_at       timestamptz,
  -- last time any check ran for this domain
  next_check_at       timestamptz,
  -- next scheduled check time for this domain
  check_interval      text NOT NULL DEFAULT 'daily' CHECK (check_interval IN ('daily', 'weekly')),
  -- how often to run checks: daily or weekly
  created_by          uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, domain)
);

CREATE INDEX client_domains_tenant_idx ON client_domains (tenant_id, verification_status, last_check_at);

ALTER TABLE client_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_domains FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON client_domains
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 2. Domain check results (one row per check type per domain per run)
CREATE TABLE domain_check_results (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  domain_id           uuid NOT NULL REFERENCES client_domains(id) ON DELETE CASCADE,
  check_type          text NOT NULL CHECK (check_type IN (
    'ct_subdomains',           -- certificate transparency subdomain search
    'ct_lookalikes',           -- certificate transparency look-alike domains
    'dns_spf',                 -- SPF record
    'dns_dkim',                -- DKIM records (selector-aware, multiple)
    'dns_dmarc',               -- DMARC record
    'dns_bimi',                -- BIMI record
    'dns_mx_tls',              -- MX TLS (STARTTLS support and cert validity)
    'tls_web_expiry',          -- TLS expiry on web host (A/AAAA)
    'tls_web_weak',            -- Weak TLS config on web host
    'tls_mail_expiry',         -- TLS expiry on mail host (MX)
    'tls_mail_weak',           -- Weak TLS config on mail host
    'hibp_breach',             -- Have I Been Pwned domain breach search
    'hudsonrock_infostealer'   -- Hudson Rock Cavalier infostealer lookup
  )),
  status              text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed', 'skipped_unverified')),
  -- skipped_unverified: domain was not verified at check time
  summary             jsonb NOT NULL DEFAULT '{}'::jsonb,
  -- structured, queryable summary (no passwords, masked emails)
  detail              jsonb,     -- full raw response (cached, never logged with secrets)
  error_message       text,
  started_at          timestamptz NOT NULL DEFAULT now(),
  completed_at        timestamptz,
  -- cache control
  cache_until         timestamptz,
  -- next run should not be before this (CT/DNS weekly, breach monthly)
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX domain_check_results_tenant_domain_idx ON domain_check_results (tenant_id, domain_id, check_type, started_at DESC);
CREATE INDEX domain_check_results_cache_idx ON domain_check_results (tenant_id, check_type, cache_until) WHERE cache_until IS NOT NULL;

ALTER TABLE domain_check_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE domain_check_results FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON domain_check_results
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 3. External breach connectors (bring your own key, stored encrypted)
CREATE TABLE external_breach_connectors (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  connector_type      text NOT NULL CHECK (connector_type IN ('hibp', 'hudsonrock')),
  name                text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
  -- MSP-friendly name
  api_key_encrypted   bytea NOT NULL,
  -- encrypted with the server master key (masterkey package)
  api_key_hmac        bytea NOT NULL,
  -- HMAC-SHA256 of the plaintext key for verification without decryption
  config_json         jsonb NOT NULL DEFAULT '{}'::jsonb,
  -- connector-specific config (e.g., HIBP base URL, Hudson Rock endpoint)
  enabled             boolean NOT NULL DEFAULT true,
  last_used_at        timestamptz,
  last_error          text,
  created_by          uuid REFERENCES admins(id) ON DELETE SET NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, connector_type, name)
);

CREATE INDEX external_breach_connectors_tenant_idx ON external_breach_connectors (tenant_id, connector_type, enabled);

ALTER TABLE external_breach_connectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE external_breach_connectors FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON external_breach_connectors
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

-- 4. Exposure alerts (new breach, new look-alike, cert expiring)
CREATE TABLE exposure_alerts (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  domain_id           uuid NOT NULL REFERENCES client_domains(id) ON DELETE CASCADE,
  alert_type          text NOT NULL CHECK (alert_type IN (
    'new_breach',              -- new breach found for verified domain
    'new_lookalike',           -- new look-alike domain in CT logs
    'cert_expiring_web',       -- web TLS cert expiring within threshold
    'cert_expiring_mail',      -- mail TLS cert expiring within threshold
    'weak_tls_detected'        -- weak TLS config detected
  )),
  severity            text NOT NULL DEFAULT 'medium' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  title               text NOT NULL CHECK (char_length(btrim(title)) BETWEEN 1 AND 256),
  detail              jsonb NOT NULL DEFAULT '{}'::jsonb,
  -- structured details (masked emails, no passwords)
  acknowledged        boolean NOT NULL DEFAULT false,
  acknowledged_by     uuid REFERENCES admins(id) ON DELETE SET NULL,
  acknowledged_at     timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX exposure_alerts_tenant_active_idx ON exposure_alerts (tenant_id, acknowledged, created_at DESC) WHERE acknowledged = false;
CREATE INDEX exposure_alerts_domain_idx ON exposure_alerts (tenant_id, domain_id, alert_type, created_at DESC);

ALTER TABLE exposure_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE exposure_alerts FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON exposure_alerts
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON
  client_domains,
  domain_check_results,
  external_breach_connectors,
  exposure_alerts
TO ruru_app;

COMMIT;