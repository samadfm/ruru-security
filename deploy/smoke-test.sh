#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Smoke test for deploy/docker-compose.yml verifying:
#   1. ruru_app exists with rolsuper=f and rolbypassrls=f (required by serverdb.Open)
#   2. tables in public schema are owned by ruru_owner, never ruru_app
#   3. ruru-server responds 200 OK on console :9443/healthz and agent :8443/agent/v1/healthz

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"

export RURU_PG_SUPER_PASSWORD="${RURU_PG_SUPER_PASSWORD:-$(openssl rand -hex 24)}"
export RURU_OWNER_PASSWORD="${RURU_OWNER_PASSWORD:-$(openssl rand -hex 24)}"
export RURU_APP_PASSWORD="${RURU_APP_PASSWORD:-$(openssl rand -hex 24)}"

cleanup() {
  docker compose -f "${COMPOSE_FILE}" down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker compose -f "${COMPOSE_FILE}" up -d --build --wait

role_flags="$(docker compose -f "${COMPOSE_FILE}" exec -T postgres \
  psql -U ruru_app -d ruru -tAc "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'ruru_app'")"
if [[ "${role_flags}" != "f|f" ]]; then
  echo "FAIL: ruru_app role flags expected f|f, got ${role_flags}" >&2
  exit 1
fi

bad_owner="$(docker compose -f "${COMPOSE_FILE}" exec -T postgres \
  psql -U ruru_app -d ruru -tAc "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner <> 'ruru_owner'")"
if [[ "${bad_owner}" != "0" ]]; then
  echo "FAIL: ${bad_owner} tables not owned by ruru_owner" >&2
  exit 1
fi

curl -fsS http://127.0.0.1:9443/healthz >/dev/null
curl -fsS http://127.0.0.1:8443/agent/v1/healthz >/dev/null

echo "PASS: Docker Compose smoke test (ruru_owner/ruru_app RLS + ports 8443/9443)"
