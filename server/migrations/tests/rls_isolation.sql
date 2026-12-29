-- SPDX-License-Identifier: AGPL-3.0-only
-- Run as ruru_app after seed.sql. Every T line states the expected result.
\echo T1 no context: expect 0 0 0
SELECT (SELECT count(*) FROM tenants),(SELECT count(*) FROM devices),(SELECT count(*) FROM events);
\echo T2 tenant A: expect 1 pc-a 1
BEGIN; SET LOCAL ruru.tenant_ids='11111111-1111-1111-1111-111111111111';
SELECT (SELECT count(*) FROM tenants),(SELECT string_agg(hostname,',') FROM devices),(SELECT count(*) FROM events);
\echo T3 insert into B while in A: expect error
INSERT INTO devices(tenant_id,status) VALUES ('22222222-2222-2222-2222-222222222222','active');
ROLLBACK;
\echo T4 update moving A device to B: expect error
BEGIN; SET LOCAL ruru.tenant_ids='11111111-1111-1111-1111-111111111111';
UPDATE devices SET tenant_id='22222222-2222-2222-2222-222222222222';
ROLLBACK;
\echo T5 direct partition read: expect permission denied
SELECT count(*) FROM events_20261201;
\echo T6 audit update: expect error
BEGIN; SET LOCAL ruru.tenant_ids='11111111-1111-1111-1111-111111111111';
INSERT INTO audit_log(tenant_id,actor,action) VALUES ('11111111-1111-1111-1111-111111111111','x','test');
UPDATE audit_log SET action='hacked';
ROLLBACK;
\echo T7 audit insert other tenant: expect error
BEGIN; SET LOCAL ruru.tenant_ids='11111111-1111-1111-1111-111111111111';
INSERT INTO audit_log(tenant_id,actor,action) VALUES ('22222222-2222-2222-2222-222222222222','x','test');
ROLLBACK;
\echo T8 garbage context: expect error, not leak
BEGIN; SET LOCAL ruru.tenant_ids='abc'; SELECT count(*) FROM devices; ROLLBACK;
\echo T9 MSP both: expect 2
BEGIN; SET LOCAL ruru.tenant_ids='11111111-1111-1111-1111-111111111111,22222222-2222-2222-2222-222222222222'; SELECT count(*) FROM devices; ROLLBACK;
\echo T10 create partition as app: expect denied
SELECT ruru_create_events_partition(current_date+1);
\echo T11 cross tenant FK: run as owner, see DATA_MODEL.md
