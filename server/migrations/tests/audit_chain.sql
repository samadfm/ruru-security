-- SPDX-License-Identifier: AGPL-3.0-only
-- Run as ruru_app after 0002; then run tamper checks as an RLS bypassing operator role (see 0002 header).
-- as ruru_app: insert rows for 2 tenants
BEGIN; SET LOCAL ruru.tenant_ids='11111111-1111-1111-1111-111111111111';
INSERT INTO audit_log(tenant_id,actor,action,target) VALUES ('11111111-1111-1111-1111-111111111111','admin-a','policy.update','p1'),('11111111-1111-1111-1111-111111111111','admin-a','device.isolate','d1');
COMMIT;
BEGIN; SET LOCAL ruru.tenant_ids='22222222-2222-2222-2222-222222222222';
INSERT INTO audit_log(tenant_id,actor,action) VALUES ('22222222-2222-2222-2222-222222222222','admin-b','login');
COMMIT;
\echo app tries to read chain head: expect denied
SELECT * FROM audit_chain_head;
\echo app tries to set chain fields itself: expect overwritten by trigger
BEGIN; SET LOCAL ruru.tenant_ids='11111111-1111-1111-1111-111111111111';
INSERT INTO audit_log(tenant_id,actor,action,chain_seq,prev_hash,entry_hash) VALUES ('11111111-1111-1111-1111-111111111111','x','forge',999,'\x00','\x00') RETURNING chain_seq;
COMMIT;
