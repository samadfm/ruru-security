-- SPDX-License-Identifier: AGPL-3.0-only
-- B-036 B-043: Web filtering policies per Client and per device with block/allow lists and categories.
-- Tenant-scoped table with FORCE ROW LEVEL SECURITY.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE web_policies (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    scope           text NOT NULL CHECK (scope IN ('tenant', 'device')),
    device_id       uuid,
    mode            text NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'audit', 'block')),
    feeds           jsonb NOT NULL DEFAULT '[]'::jsonb,
    block_list      text[] NOT NULL DEFAULT '{}'::text[],
    allow_list      text[] NOT NULL DEFAULT '{}'::text[],
    categories      jsonb NOT NULL DEFAULT '{}'::jsonb,
    allow_local_exceptions boolean NOT NULL DEFAULT false,
    version         bigint NOT NULL DEFAULT 1,
    updated_by      text NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 254),
    updated_by_id   uuid REFERENCES admins(id) ON DELETE SET NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    CHECK (cardinality(block_list) <= 5000),
    CHECK (cardinality(allow_list) <= 5000)
);

-- Composite FK: (tenant_id, device_id) references devices
ALTER TABLE web_policies
    ADD CONSTRAINT web_policies_device_fk
    FOREIGN KEY (tenant_id, device_id)
    REFERENCES devices (tenant_id, id)
    ON DELETE CASCADE;

-- Ensure device_id is set only when scope = 'device'
ALTER TABLE web_policies
    ADD CONSTRAINT web_policies_scope_device_check
    CHECK (
        (scope = 'device' AND device_id IS NOT NULL) OR
        (scope = 'tenant' AND device_id IS NULL)
    );

CREATE INDEX web_policies_tenant_scope ON web_policies (tenant_id, scope);
CREATE INDEX web_policies_tenant_device ON web_policies (tenant_id, device_id) WHERE device_id IS NOT NULL;

ALTER TABLE web_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON web_policies
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON web_policies TO ruru_app;

COMMIT;
