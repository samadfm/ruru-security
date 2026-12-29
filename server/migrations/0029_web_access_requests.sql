-- SPDX-License-Identifier: AGPL-3.0-only
-- B-036 B-043: Web access requests from devices (Business flow).
-- Tenant-scoped table with FORCE ROW LEVEL SECURITY.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE web_access_requests (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id       uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    requester       text NOT NULL CHECK (char_length(requester) BETWEEN 1 AND 256),
    domain          text NOT NULL CHECK (char_length(domain) BETWEEN 1 AND 253),
    reason          text NOT NULL DEFAULT '' CHECK (char_length(reason) <= 200),
    source          text NOT NULL CHECK (source IN ('feed', 'list', 'category')),
    status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'declined', 'expired')),
    decided_by      text CHECK (length(decided_by) <= 254),
    scope           text CHECK (scope IN ('device', 'tenant')),
    expires_at      timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);

-- Dedupe: only one pending request per device per domain
CREATE UNIQUE INDEX web_access_requests_dedupe_pending
    ON web_access_requests (tenant_id, device_id, lower(domain))
    WHERE status = 'pending';

CREATE INDEX web_access_requests_tenant_status ON web_access_requests (tenant_id, status, created_at DESC);
CREATE INDEX web_access_requests_tenant_device ON web_access_requests (tenant_id, device_id, created_at DESC);

ALTER TABLE web_access_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_access_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY ruru_tenant_isolation ON web_access_requests
    USING (tenant_id = ANY (ruru_tenants()))
    WITH CHECK (tenant_id = ANY (ruru_tenants()));

GRANT SELECT, INSERT, UPDATE, DELETE ON web_access_requests TO ruru_app;

COMMIT;
