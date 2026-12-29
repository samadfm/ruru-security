#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Uninstalls the Linux Ruru Server systemd unit and binary.
# Preserves /var/lib/ruru/server, /etc/ruru, and PostgreSQL data unless --purge is passed.
set -euo pipefail

PURGE=0

usage() {
  cat <<'EOF'
Usage: sudo ./packaging/linux/uninstall-server.sh [--purge]

Options:
  --purge     Also remove /var/lib/ruru/server and /etc/ruru (PostgreSQL database is never dropped automatically)
  -h, --help  Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge)
      PURGE=1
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
  echo "uninstall-server.sh must be run as root (use sudo)." >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl stop ruru-server.service 2>/dev/null || true
  systemctl disable ruru-server.service 2>/dev/null || true
  rm -f /etc/systemd/system/ruru-server.service
  systemctl daemon-reload || true
fi

rm -f /usr/bin/ruru-server /usr/bin/ruru-server.prev

if [[ "${PURGE}" -eq 1 ]]; then
  rm -rf /var/lib/ruru/server /etc/ruru
  if id -u ruru >/dev/null 2>&1; then
    userdel ruru 2>/dev/null || true
  fi
  echo "Ruru Server removed and /var/lib/ruru/server + /etc/ruru purged."
  echo "Note: PostgreSQL database 'ruru' was left intact; drop it manually if desired."
else
  echo "Ruru Server service and binary removed. Data in /var/lib/ruru/server and config in /etc/ruru preserved."
fi
