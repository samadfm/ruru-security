-- SPDX-License-Identifier: AGPL-3.0-only
-- B-053 Item 2: Client contact person, support email, and alert email fields on tenants.
-- tenants already enforces FORCE ROW LEVEL SECURITY via ruru_tenant_isolation.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE tenants
  ADD COLUMN contact_person text NOT NULL DEFAULT '' CHECK (length(contact_person) <= 128),
  ADD COLUMN support_email  text NOT NULL DEFAULT '' CHECK (length(support_email) <= 254),
  ADD COLUMN alert_email    text NOT NULL DEFAULT '' CHECK (length(alert_email) <= 254);

COMMIT;
