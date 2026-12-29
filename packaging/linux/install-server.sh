#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Installs Ruru Server on Ubuntu 24.04 (noble) or Debian 12 (bookworm) with
# PostgreSQL 16 (distro or official PGDG), dedicated non-root ruru user,
# /var/lib/ruru/server data directory, /etc/ruru/server.env (0600), and a
# hardened systemd unit.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

PUBLIC_NAME=""
AGENT_ADDR=":8443"
CONSOLE_ADDR="127.0.0.1:9443"
RELEASE_DIR=""
CONSOLE_DIR=""
SKIP_DB_INIT=0

usage() {
  cat <<'EOF'
Usage: sudo ./packaging/linux/install-server.sh [options]

Options:
  --public-name <host>     Public DNS name (or static IP) added to RURU_TLS_HOSTS
  --agent-addr <addr>      Agent gateway bind address (default: :8443)
  --console-addr <addr>    Console bind address (default: 127.0.0.1:9443)
  --release-dir <dir>      Directory containing linux-<arch>/ruru-server (default: <repo>/dist/release)
  --console-dir <dir>      Directory containing built console dist/ (default: <repo>/console/dist)
  --skip-db-init           Skip PostgreSQL 16 installation and database initialization
  -h, --help               Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --public-name)
      [[ $# -ge 2 ]] || { echo "Missing value for --public-name" >&2; exit 1; }
      PUBLIC_NAME="$2"
      shift 2
      ;;
    --agent-addr)
      [[ $# -ge 2 ]] || { echo "Missing value for --agent-addr" >&2; exit 1; }
      AGENT_ADDR="$2"
      shift 2
      ;;
    --console-addr)
      [[ $# -ge 2 ]] || { echo "Missing value for --console-addr" >&2; exit 1; }
      CONSOLE_ADDR="$2"
      shift 2
      ;;
    --release-dir)
      [[ $# -ge 2 ]] || { echo "Missing value for --release-dir" >&2; exit 1; }
      RELEASE_DIR="$2"
      shift 2
      ;;
    --console-dir)
      [[ $# -ge 2 ]] || { echo "Missing value for --console-dir" >&2; exit 1; }
      CONSOLE_DIR="$2"
      shift 2
      ;;
    --skip-db-init)
      SKIP_DB_INIT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "install-server.sh must be run as root (use sudo)." >&2
  exit 1
fi

if [[ -n "${PUBLIC_NAME}" ]]; then
  if [[ ! "${PUBLIC_NAME}" =~ ^[A-Za-z0-9.:-]+$ ]] || [[ "${PUBLIC_NAME}" == *"*"* ]]; then
    echo "Invalid --public-name value: must be a hostname or IP without scheme, port, or wildcards." >&2
    exit 1
  fi
fi

detect_arch() {
  local m
  m="$(uname -m)"
  case "${m}" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "Unsupported CPU architecture: ${m}" >&2
      exit 1
      ;;
  esac
}

detect_os() {
  if [[ ! -r /etc/os-release ]]; then
    echo "Cannot detect OS (/etc/os-release missing)." >&2
    exit 1
  fi
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-}"
  OS_VERSION_ID="${VERSION_ID:-}"
  OS_CODENAME="${VERSION_CODENAME:-}"
  case "${OS_ID}:${OS_VERSION_ID}" in
    ubuntu:24.04|debian:12)
      ;;
    *)
      echo "Unsupported OS ${OS_ID} ${OS_VERSION_ID}. Supported: Ubuntu 24.04 and Debian 12." >&2
      exit 1
      ;;
  esac
}

install_postgres_16() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  if [[ "${OS_ID}" == "ubuntu" ]]; then
    apt-get install -y -qq postgresql-16 postgresql-client-16 openssl ca-certificates
  else
    # Debian 12 ships PostgreSQL 15; use official PGDG repository for PostgreSQL 16.
    apt-get install -y -qq curl gnupg lsb-release openssl ca-certificates
    install -d -m 0755 /usr/share/postgresql-common/pgdg
    if [[ ! -f /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc ]]; then
      curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
        -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
      chmod 0644 /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
    fi
    printf 'deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt %s-pgdg main\n' \
      "${OS_CODENAME}" > /etc/apt/sources.list.d/pgdg.list
    apt-get update -qq
    apt-get install -y -qq postgresql-16 postgresql-client-16
  fi
  systemctl enable --now postgresql.service
}

generate_secret() {
  openssl rand -base64 24 | tr '+/' 'AB' | tr -d '='
}

init_database() {
  local owner_pass app_pass
  owner_pass="$(generate_secret)"
  app_pass="$(generate_secret)"

  su - postgres -c "psql -v ON_ERROR_STOP=1" <<'SQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ruru_owner') THEN
    CREATE ROLE ruru_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ruru_app') THEN
    CREATE ROLE ruru_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;
SQL

  su - postgres -c "psql -v ON_ERROR_STOP=1" <<SQL
SET log_statement = 'none';
ALTER ROLE ruru_owner WITH PASSWORD '${owner_pass}';
ALTER ROLE ruru_app WITH PASSWORD '${app_pass}';
SQL

  local db_exists
  db_exists="$(su - postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='ruru'\"")"
  if [[ "${db_exists}" != "1" ]]; then
    su - postgres -c "psql -v ON_ERROR_STOP=1 -c \"CREATE DATABASE ruru OWNER ruru_owner;\""
  fi

  RURU_APP_DSN="postgres://ruru_app:${app_pass}@127.0.0.1:5432/ruru?sslmode=disable"
  RURU_OWNER_DSN="postgres://ruru_owner:${owner_pass}@127.0.0.1:5432/ruru?sslmode=disable"
}

detect_os
ARCH="$(detect_arch)"

if [[ -z "${RELEASE_DIR}" ]]; then
  RELEASE_DIR="${REPO_ROOT}/dist/release"
fi
if [[ -z "${CONSOLE_DIR}" ]]; then
  CONSOLE_DIR="${REPO_ROOT}/console/dist"
fi

SERVER_BIN="${RELEASE_DIR}/linux-${ARCH}/ruru-server"
if [[ ! -f "${SERVER_BIN}" ]]; then
  echo "ruru-server binary not found at ${SERVER_BIN}. Run scripts/build-release.ps1 first." >&2
  exit 1
fi
if [[ ! -f "${CONSOLE_DIR}/index.html" ]]; then
  echo "Built console assets not found at ${CONSOLE_DIR}/index.html." >&2
  exit 1
fi

if ! id -u ruru >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin --user-group ruru
fi

install -d -m 0700 -o ruru -g ruru /var/lib/ruru/server
install -d -m 0750 -o ruru -g ruru /var/lib/ruru/server/console
install -d -m 0750 -o ruru -g ruru /var/lib/ruru/server/releases
install -d -m 0750 -o root -g ruru /etc/ruru
install -d -m 0700 -o root -g root /etc/ruru/keys

install -m 0755 -o root -g root "${SERVER_BIN}" /usr/bin/ruru-server

rm -rf /var/lib/ruru/server/console/*
cp -a "${CONSOLE_DIR}/." /var/lib/ruru/server/console/
chown -R ruru:ruru /var/lib/ruru/server/console

rm -rf /var/lib/ruru/server/releases/*
cp -a "${RELEASE_DIR}/." /var/lib/ruru/server/releases/
chown -R ruru:ruru /var/lib/ruru/server/releases

RURU_APP_DSN=""
RURU_OWNER_DSN=""
if [[ "${SKIP_DB_INIT}" -eq 0 ]]; then
  install_postgres_16
  init_database
fi

ENV_FILE="/etc/ruru/server.env"
if [[ ! -f "${ENV_FILE}" ]] || [[ "${SKIP_DB_INIT}" -eq 0 ]]; then
  {
    printf 'RURU_DATA_DIR=/var/lib/ruru/server\n'
    printf 'RURU_CONSOLE_DIR=/var/lib/ruru/server/console\n'
    printf 'RURU_RELEASE_DIR=/var/lib/ruru/server/releases\n'
    printf 'RURU_AGENT_ADDR=%s\n' "${AGENT_ADDR}"
    printf 'RURU_CONSOLE_ADDR=%s\n' "${CONSOLE_ADDR}"
    if [[ -n "${PUBLIC_NAME}" ]]; then
      printf 'RURU_TLS_HOSTS=%s\n' "${PUBLIC_NAME}"
    fi
    if [[ -n "${RURU_APP_DSN}" ]]; then
      printf 'RURU_DATABASE_DSN=%s\n' "${RURU_APP_DSN}"
    fi
  } > "${ENV_FILE}"
  chown ruru:ruru "${ENV_FILE}"
  chmod 0600 "${ENV_FILE}"
fi

if [[ -n "${RURU_OWNER_DSN}" ]]; then
  OWNER_ENV="/etc/ruru/keys/owner.env"
  printf 'RURU_OWNER_DSN=%s\n' "${RURU_OWNER_DSN}" > "${OWNER_ENV}"
  chown root:root "${OWNER_ENV}"
  chmod 0600 "${OWNER_ENV}"
  RURU_DATABASE_DSN="${RURU_OWNER_DSN}" /usr/bin/ruru-server migrate
fi

install -m 0644 -o root -g root "${SCRIPT_DIR}/ruru-server.service" /etc/systemd/system/ruru-server.service
systemctl daemon-reload
systemctl enable --now ruru-server.service

echo "Ruru Server installed and started."
echo "Agent listener:   ${AGENT_ADDR}"
echo "Console listener: ${CONSOLE_ADDR} (localhost by default)"
if [[ -n "${PUBLIC_NAME}" ]]; then
  echo "Public TLS host:  ${PUBLIC_NAME}"
fi
