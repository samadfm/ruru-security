-- SPDX-License-Identifier: AGPL-3.0-only
-- ADR-048 fix: devices enrolled before migration 0078 have no Site. The NOT VALID check
-- from 0078 still blocks every UPDATE of such a row (for example the agent report),
-- so give every such device the Default Site of its tenant and then validate the check.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';

SELECT set_config('ruru.tenant_ids', COALESCE((SELECT string_agg(id::text, ',') FROM tenant_registry), ''), true);

INSERT INTO client_sites (id, tenant_id, name)
SELECT gen_random_uuid(), t.id, 'Default Site'
  FROM tenant_registry t
 WHERE EXISTS (SELECT 1 FROM devices d WHERE d.tenant_id = t.id AND d.site_id IS NULL AND d.status <> 'revoked')
   AND NOT EXISTS (SELECT 1 FROM client_sites s WHERE s.tenant_id = t.id AND lower(btrim(s.name)) = 'default site');

UPDATE devices d
   SET site_id = (SELECT s.id FROM client_sites s
                   WHERE s.tenant_id = d.tenant_id AND lower(btrim(s.name)) = 'default site'
                   ORDER BY s.created_at LIMIT 1)
 WHERE d.site_id IS NULL AND d.status <> 'revoked';

ALTER TABLE devices VALIDATE CONSTRAINT devices_site_id_not_null;

SELECT set_config('ruru.tenant_ids', '', true);

COMMIT;