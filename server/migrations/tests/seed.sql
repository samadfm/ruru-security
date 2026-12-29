-- SPDX-License-Identifier: AGPL-3.0-only
-- Seed as ruru_owner. See README in DATA_MODEL.md section 6.
\set ON_ERROR_STOP 0
-- owner creates partition and seed tenants (owner also subject to FORCE RLS, so set context)
SELECT ruru_create_events_partition(current_date);
BEGIN;
SET LOCAL ruru.tenant_ids = '11111111-1111-1111-1111-111111111111,22222222-2222-2222-2222-222222222222';
INSERT INTO tenants(id,name) VALUES ('11111111-1111-1111-1111-111111111111','Client A'),('22222222-2222-2222-2222-222222222222','Client B');
INSERT INTO devices(tenant_id,status,hostname) VALUES ('11111111-1111-1111-1111-111111111111','active','pc-a'),('22222222-2222-2222-2222-222222222222','active','pc-b');
INSERT INTO events VALUES ('11111111-1111-1111-1111-111111111111',null,gen_random_uuid(),now(),'process','start','{}'),('22222222-2222-2222-2222-222222222222',null,gen_random_uuid(),now(),'process','start','{}');
COMMIT;
