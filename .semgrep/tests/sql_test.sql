/* ruleid: ruru-sql-rls-required */
CREATE TABLE devices (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id)
);

/* ok: ruru-sql-rls-required */
CREATE TABLE installation (
  id boolean PRIMARY KEY DEFAULT true CHECK (id),
  name text NOT NULL
);

/* ok: ruru-sql-rls-required */
CREATE TABLE admins (
  id uuid PRIMARY KEY,
  email text NOT NULL
);

/* ok: ruru-sql-rls-required */
CREATE TABLE admin_mfa (
  id uuid PRIMARY KEY,
  admin_id uuid NOT NULL REFERENCES admins(id)
);

/* ok: ruru-sql-rls-required */
CREATE TABLE admin_sessions (
  token_hash bytea PRIMARY KEY,
  admin_id uuid NOT NULL REFERENCES admins(id)
);

/* ok: ruru-sql-rls-required */
CREATE TABLE tenants (
  id uuid PRIMARY KEY,
  name text NOT NULL
);

/* ruleid: ruru-sql-rls-required */
CREATE TABLE new_tenant_table (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id)
);
ALTER TABLE new_tenant_table ENABLE ROW LEVEL SECURITY;