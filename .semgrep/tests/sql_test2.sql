/* ruleid: ruru-sql-permissive-policy */
CREATE POLICY tenant_isolation ON devices
  USING (true)
  WITH CHECK (tenant_id = ANY (ruru_tenants()));

/* ruleid: ruru-sql-permissive-policy */
CREATE POLICY tenant_isolation ON devices
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (true);

/* ruleid: ruru-sql-permissive-policy */
CREATE POLICY tenant_isolation ON devices
  USING (true)
  WITH CHECK (true);

/* ok: ruru-sql-permissive-policy */
CREATE POLICY tenant_isolation ON devices
  USING (tenant_id = ANY (ruru_tenants()))
  WITH CHECK (tenant_id = ANY (ruru_tenants()));