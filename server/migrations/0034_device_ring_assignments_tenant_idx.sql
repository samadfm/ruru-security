-- SPDX-License-Identifier: AGPL-3.0-only
-- Add index on device_ring_assignments(tenant_id) for tenant-scoped queries.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE INDEX IF NOT EXISTS device_ring_assignments_tenant ON device_ring_assignments (tenant_id);

COMMIT;