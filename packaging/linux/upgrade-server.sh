#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Safely upgrades an installed Linux Ruru Server.
# Refuses any build without a passing ci-manifest.json whose binary and console
# SHA-256 hashes match the files on disk (same guarantee as upgrade-local.ps1).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

MANIFEST_PATH=""
RELEASE_DIR=""
CONSOLE_DIR=""
VERIFY_ONLY=0

usage() {
  cat <<'EOF'
Usage: sudo ./packaging/linux/upgrade-server.sh [options]

Options:
  --manifest <file>      Path to ci-manifest.json (default: <repo>/dist/ci-manifest.json)
  --release-dir <dir>    Directory containing release binaries (default: <repo>/dist/release)
  --console-dir <dir>    Directory containing built console assets (default: <repo>/console/dist)
  --verify-only          Validate ci-manifest.json and file hashes, then exit without modifying system
  -h, --help             Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest)
      [[ $# -ge 2 ]] || { echo "Missing value for --manifest" >&2; exit 1; }
      MANIFEST_PATH="$2"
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
    --verify-only)
      VERIFY_ONLY=1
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

if [[ -z "${MANIFEST_PATH}" ]]; then
  MANIFEST_PATH="${REPO_ROOT}/dist/ci-manifest.json"
fi
if [[ -z "${RELEASE_DIR}" ]]; then
  RELEASE_DIR="${REPO_ROOT}/dist/release"
fi
if [[ -z "${CONSOLE_DIR}" ]]; then
  CONSOLE_DIR="${REPO_ROOT}/console/dist"
fi

ARCH="$(detect_arch)"
REQ_SERVER_REL="linux-${ARCH}/ruru-server"

verify_ci_manifest() {
  if [[ ! -f "${MANIFEST_PATH}" ]]; then
    echo "Refusing upgrade: CI build manifest not found at ${MANIFEST_PATH}. Run CI on HEAD first." >&2
    exit 1
  fi
  python3 - "${MANIFEST_PATH}" "${RELEASE_DIR}" "${CONSOLE_DIR}" "${REQ_SERVER_REL}" <<'PY'
import hashlib
import json
import os
import re
import sys

manifest_path, release_dir, console_dir, req_server_rel = sys.argv[1:5]

with open(manifest_path, "r", encoding="utf-8") as f:
    m = json.load(f)

if not isinstance(m, dict) or m.get("overall") != "PASSED":
    sys.exit("Refusing upgrade: CI manifest overall status is not PASSED.")

commit = str(m.get("git_commit", "")).strip().lower()
if not re.fullmatch(r"[0-9a-f]{40}", commit):
    sys.exit(f"Refusing upgrade: invalid git_commit '{commit}' in CI manifest.")

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def check_safe_rel(rel):
    if not rel or rel.startswith("/") or "\\" in rel or ".." in rel.split("/"):
        sys.exit(f"Refusing upgrade: unsafe relative path '{rel}' in CI manifest.")

binaries = m.get("binaries")
if not isinstance(binaries, dict) or not binaries:
    sys.exit("Refusing upgrade: CI manifest binaries map is missing or empty.")

if req_server_rel not in binaries:
    sys.exit(f"Refusing upgrade: CI manifest missing required binary '{req_server_rel}'.")

for rel, expected in binaries.items():
    check_safe_rel(rel)
    full = os.path.join(release_dir, rel)
    if not os.path.isfile(full):
        sys.exit(f"Refusing stale build: missing binary '{full}'.")
    actual = sha256_file(full)
    if actual != str(expected).strip().lower():
        sys.exit(f"Refusing tampered binary '{rel}': expected {expected}, got {actual}.")

console = m.get("console")
if not isinstance(console, dict) or not console:
    sys.exit("Refusing upgrade: CI manifest console map is missing or empty.")
if "index.html" not in console:
    sys.exit("Refusing upgrade: CI manifest console map missing index.html.")

expected_console = set()
for rel, expected in console.items():
    check_safe_rel(rel)
    full = os.path.join(console_dir, rel)
    if not os.path.isfile(full):
        sys.exit(f"Refusing stale console build: missing '{full}'.")
    actual = sha256_file(full)
    if actual != str(expected).strip().lower():
        sys.exit(f"Refusing tampered console asset '{rel}': expected {expected}, got {actual}.")
    expected_console.add(rel)

for root_dir, _, files in os.walk(console_dir):
    for name in files:
        full = os.path.join(root_dir, name)
        rel = os.path.relpath(full, console_dir).replace("\\", "/")
        if rel not in expected_console:
            sys.exit(f"Refusing unexpected console file not in CI manifest: '{rel}'.")
PY
}

verify_ci_manifest

if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
  echo "CI build manifest verified successfully (${MANIFEST_PATH})."
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "upgrade-server.sh must be run as root (use sudo)." >&2
  exit 1
fi

SERVER_BIN="${RELEASE_DIR}/${REQ_SERVER_REL}"
systemctl stop ruru-server.service || true

if [[ -f /usr/bin/ruru-server ]]; then
  cp -a /usr/bin/ruru-server /usr/bin/ruru-server.prev
fi
install -m 0755 -o root -g root "${SERVER_BIN}" /usr/bin/ruru-server

rm -rf /var/lib/ruru/server/console/*
cp -a "${CONSOLE_DIR}/." /var/lib/ruru/server/console/
chown -R ruru:ruru /var/lib/ruru/server/console

rm -rf /var/lib/ruru/server/releases/*
cp -a "${RELEASE_DIR}/." /var/lib/ruru/server/releases/
chown -R ruru:ruru /var/lib/ruru/server/releases

if [[ -f /etc/ruru/keys/owner.env ]]; then
  # shellcheck disable=SC1091
  . /etc/ruru/keys/owner.env
  if [[ -n "${RURU_OWNER_DSN:-}" ]]; then
    RURU_DATABASE_DSN="${RURU_OWNER_DSN}" /usr/bin/ruru-server migrate
  fi
fi

install -m 0644 -o root -g root "${SCRIPT_DIR}/ruru-server.service" /etc/systemd/system/ruru-server.service
systemctl daemon-reload
if ! systemctl start ruru-server.service || ! systemctl is-active --quiet ruru-server.service; then
  echo "ruru-server failed to start after upgrade; rolling back to previous binary." >&2
  if [[ -f /usr/bin/ruru-server.prev ]]; then
    install -m 0755 -o root -g root /usr/bin/ruru-server.prev /usr/bin/ruru-server
    systemctl start ruru-server.service || true
  fi
  exit 1
fi

echo "Ruru Server upgraded and running."
