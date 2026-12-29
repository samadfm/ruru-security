-- SPDX-License-Identifier: AGPL-3.0-only
-- B-035: Firewall profiles and rules per device. Ruru-owned rules only (never delete rules Ruru did not create).
-- Tenant-scoped tables enforce FORCE ROW LEVEL SECURITY with ruru_tenant_isolation policy.

BEGIN;

CREATE TABLE firewall_rules (
    rule_id           uuid PRIMARY KEY,
    tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id         uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    profile           text NOT NULL CHECK (profile IN ('domain', 'private', 'public')),
    direction         text NOT NULL CHECK (direction IN ('inbound', 'outbound')),
    action            text NOT NULL CHECK (action IN ('allow', 'block')),
    name              text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
    description       text DEFAULT '' CHECK (length(description) <= 1000),
    local_address     text DEFAULT '' CHECK (length(local_address) <= 256),
    remote_address    text DEFAULT '' CHECK (length(remote_address) <= 256),
    protocol          text NOT NULL CHECK (protocol IN ('tcp', 'udp', 'any', 'icmpv4', 'icmpv6')),
    local_port        text DEFAULT '' CHECK (length(local_port) <= 64),
    remote_port       text DEFAULT '' CHECK (length(remote_port) <= 64),
    interface_types   text DEFAULT '' CHECK (length(interface_types) <= 64), -- 'lan', 'wireless', 'ras', 'any'
    enabled           boolean NOT NULL DEFAULT true,
    ruru_owned        boolean NOT NULL DEFAULT true, -- Only Ruru-owned rules are managed; never delete others
    created_by        uuid REFERENCES admins(id) ON DELETE SET NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX firewall_rules_tenant_device ON firewall_rules (tenant_id, device_id, profile, direction, action);
CREATE INDEX firewall_rules_tenant_profile ON firewall_rules (tenant_id, profile, direction);

ALTER TABLE firewall_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE firewall_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON firewall_rules
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

CREATE TABLE firewall_profiles (
    profile_id        uuid PRIMARY KEY,
    tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id         uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    profile           text NOT NULL CHECK (profile IN ('domain', 'private', 'public')),
    enabled           boolean NOT NULL DEFAULT true,
    default_inbound   text NOT NULL DEFAULT 'block' CHECK (default_inbound IN ('allow', 'block')),
    default_outbound  text NOT NULL DEFAULT 'allow' CHECK (default_outbound IN ('allow', 'block')),
    ruru_managed      boolean NOT NULL DEFAULT true, -- Ruru manages these profiles via policy
    created_by        uuid REFERENCES admins(id) ON DELETE SET NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, device_id, profile)
);

CREATE INDEX firewall_profiles_tenant_device ON firewall_profiles (tenant_id, device_id);

ALTER TABLE firewall_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE firewall_profiles FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON firewall_profiles
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON
    firewall_rules,
    firewall_profiles
TO ruru_app;

COMMIT;
