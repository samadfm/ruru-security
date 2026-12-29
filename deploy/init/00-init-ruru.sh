#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# PostgreSQL initialization for Ruru Server Docker Compose (T-032, T-057).
# Creates least-privilege ruru_owner (schema owner for migrations) and ruru_app
# (runtime role with NOSUPERUSER NOBYPASSRLS required by serverdb.Open), then
# applies 0001_init.sql strictly as ruru_owner.

set -euo pipefail

: "${RURU_APP_PASSWORD:?RURU_APP_PASSWORD must be set}"
: "${RURU_OWNER_PASSWORD:?RURU_OWNER_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname postgres \
  -v app_pass="${RURU_APP_PASSWORD}" \
  -v owner_pass="${RURU_OWNER_PASSWORD}" <<'SQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ruru_owner') THEN
    CREATE ROLE ruru_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ruru_app') THEN
    CREATE ROLE ruru_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END $$;

ALTER ROLE ruru_owner WITH PASSWORD :'owner_pass';
ALTER ROLE ruru_app   WITH PASSWORD :'app_pass';
SQL

if ! psql -tAc "SELECT 1 FROM pg_database WHERE datname = 'ruru'" --username "${POSTGRES_USER}" --dbname postgres | grep -qx '1'; then
  psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname postgres \
    -c "CREATE DATABASE ruru OWNER ruru_owner;"
fi

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname ruru <<'SQL'
CREATE EXTENSION IF NOT EXISTS pgcrypto;
ALTER SCHEMA public OWNER TO ruru_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL

for migration in /ruru-migrations/*.sql; do
  [ -f "${migration}" ] || continue
  PGPASSWORD="${RURU_OWNER_PASSWORD}" psql -v ON_ERROR_STOP=1 \
    --username ruru_owner --dbname ruru \
    -f "${migration}"
done
