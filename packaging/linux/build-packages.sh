#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds .deb and (when rpmbuild is installed) .rpm packages for ruru-server
# and ruru-agent for linux/amd64 and linux/arm64 from dist/release/.

set -euo pipefail

VERSION="${1:-0.1.0}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
RELEASE_DIR="${REPO_ROOT}/dist/release"
PKG_OUT="${REPO_ROOT}/dist/packages"
mkdir -p "${PKG_OUT}"

build_deb() {
  local pkg="$1"
  local arch="$2"
  local bin_dir="${RELEASE_DIR}/linux-${arch}"
  local work
  work="$(mktemp -d)"
  trap 'rm -rf "${work}"' RETURN

  mkdir -p "${work}/DEBIAN" "${work}/usr/bin" "${work}/usr/lib/systemd/system"

  if [[ "${pkg}" == "ruru-server" ]]; then
    install -m 0755 "${bin_dir}/ruru-server" "${work}/usr/bin/ruru-server"
    install -m 0644 "${SCRIPT_DIR}/ruru-server.service" "${work}/usr/lib/systemd/system/ruru-server.service"
    mkdir -p "${work}/var/lib/ruru" "${work}/etc/ruru"
    sed -e "s/@VERSION@/${VERSION}/g" -e "s/@ARCH@/${arch}/g" \
      "${SCRIPT_DIR}/deb/control-server" > "${work}/DEBIAN/control"
  else
    install -m 0755 "${bin_dir}/ruru-agent" "${work}/usr/bin/ruru-agent"
    install -m 0755 "${bin_dir}/ruru-agent-updater" "${work}/usr/bin/ruru-agent-updater"
    install -m 0644 "${SCRIPT_DIR}/ruru-agent.service" "${work}/usr/lib/systemd/system/ruru-agent.service"
    mkdir -p "${work}/var/lib/ruru-agent"
    sed -e "s/@VERSION@/${VERSION}/g" -e "s/@ARCH@/${arch}/g" \
      "${SCRIPT_DIR}/deb/control-agent" > "${work}/DEBIAN/control"
  fi

  dpkg-deb --build --root-owner-group "${work}" "${PKG_OUT}/${pkg}_${VERSION}_${arch}.deb"
}

for arch in amd64 arm64; do
  if [[ ! -d "${RELEASE_DIR}/linux-${arch}" ]]; then
    echo "Missing ${RELEASE_DIR}/linux-${arch}; build Go release binaries first." >&2
    exit 1
  fi
  if command -v dpkg-deb >/dev/null 2>&1; then
    build_deb ruru-server "${arch}"
    build_deb ruru-agent "${arch}"
  fi
  if command -v rpmbuild >/dev/null 2>&1; then
    rpm_arch="${arch}"
    [[ "${arch}" == "amd64" ]] && rpm_arch="x86_64"
    [[ "${arch}" == "arm64" ]] && rpm_arch="aarch64"
    rpm_top="$(mktemp -d)"
    mkdir -p "${rpm_top}/SOURCES" "${rpm_top}/RPMS"
    cp "${RELEASE_DIR}/linux-${arch}/ruru-server" "${SCRIPT_DIR}/ruru-server.service" "${rpm_top}/SOURCES/"
    cp "${RELEASE_DIR}/linux-${arch}/ruru-agent" "${RELEASE_DIR}/linux-${arch}/ruru-agent-updater" "${SCRIPT_DIR}/ruru-agent.service" "${rpm_top}/SOURCES/"
    rpmbuild -bb --target "${rpm_arch}" --define "_topdir ${rpm_top}" --define "_version ${VERSION}" "${SCRIPT_DIR}/rpm/ruru-server.spec"
    rpmbuild -bb --target "${rpm_arch}" --define "_topdir ${rpm_top}" --define "_version ${VERSION}" "${SCRIPT_DIR}/rpm/ruru-agent.spec"
    find "${rpm_top}/RPMS" -name '*.rpm' -exec cp {} "${PKG_OUT}/" \;
    rm -rf "${rpm_top}"
  fi
done

echo "Packages written to ${PKG_OUT}"
