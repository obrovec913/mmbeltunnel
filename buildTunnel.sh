#!/bin/bash
# ---------------------------------------------------------------------------
# mmbeltunnel - full build with the new bee2evp BTLS stack.
#
# The script clones bee2evp (with the bee2 submodule), builds OpenSSL with
# the BTLS patch and the bee2evp engine, installs everything into INSTALL_DIR
# and compiles the tunnel against it.
#
# Environment:
#   PRODUCT_NAME   - program name (default: mmbeltunnel)
#   PRODUCT_VERSION- package version (default: 3.0)
#   INSTALL_DIR    - installation prefix (default: /opt/<PRODUCT_NAME>)
#   SRC_DIR        - bee2evp source tree (default: /opt/<PRODUCT_NAME>-src)
#   OPENSSL_TAG    - OpenSSL tag to build (default: openssl-3.3.1)
#   RUN_SELFTEST   - set to 1 to run the bee2evp self-test after build
# ---------------------------------------------------------------------------
set -euo pipefail

export START_DIR="$(pwd)"
export PRODUCT_NAME="${PRODUCT_NAME:-mmbeltunnel}"
export PRODUCT_VERSION="${PRODUCT_VERSION:-3.0}"
export INSTALL_DIR="${INSTALL_DIR:-/opt/${PRODUCT_NAME}}"
SRC_DIR="${SRC_DIR:-/opt/${PRODUCT_NAME}-src}"
BEE2EVP_SRC="${SRC_DIR}/bee2evp"
BEE2EVP_REPO="${BEE2EVP_REPO:-https://github.com/bcrypto/bee2evp.git}"
OPENSSL_TAG="${OPENSSL_TAG:-openssl-3.3.1}"

as_root() {
  if [ "$(id -u)" = "0" ]; then
    "$@"
  else
    sudo "$@"
  fi
}

install_prereq() {
  if command -v git >/dev/null 2>&1 &&
     command -v gcc >/dev/null 2>&1 &&
     command -v make >/dev/null 2>&1 &&
     command -v cmake >/dev/null 2>&1 &&
     command -v python3 >/dev/null 2>&1 &&
     [ -f /usr/include/libconfig.h ]; then
    return
  fi
  as_root apt-get update
  as_root apt-get install -y git gcc make cmake python3 libconfig-dev dpkg
}

fetch_sources() {
  as_root mkdir -p "${INSTALL_DIR}"
  as_root chown "$(id -u):$(id -g)" "${INSTALL_DIR}"
  if [ ! -d "${BEE2EVP_SRC}/.git" ]; then
    as_root mkdir -p "${SRC_DIR}"
    as_root chown "$(id -u):$(id -g)" "${SRC_DIR}"
    git clone "${BEE2EVP_REPO}" "${BEE2EVP_SRC}"
  fi
  cd "${BEE2EVP_SRC}"
  git submodule update --init --recursive
}

build_bee2evp() {
  cd "${BEE2EVP_SRC}"
  export BEE2EVP_INSTALL_DIR="${INSTALL_DIR}"
  bash ./scripts/build.sh -s -b "${OPENSSL_TAG}"
  if [ "${RUN_SELFTEST:-0}" = "1" ]; then
    bash ./scripts/build.sh -t "${OPENSSL_TAG}" || true
  fi
}

install_tunnel_files() {
  cd "${START_DIR}"
  as_root mkdir -p "${INSTALL_DIR}/share"
  as_root cp "${START_DIR}/config.ini" "${INSTALL_DIR}/share/config.ini"
  as_root cp -r "${START_DIR}/keys" "${INSTALL_DIR}/keys"
  as_root cp "${START_DIR}/openssl.cnf" "${INSTALL_DIR}/openssl.cnf"
  as_root sed -i -r \
    "s|^dynamic_path = .*$|dynamic_path = ${INSTALL_DIR}/lib/libbee2evp.so|g" \
    "${INSTALL_DIR}/openssl.cnf"
  touch "${INSTALL_DIR}/server_client.log"
  chmod +x "${START_DIR}/build00.sh"
  "${START_DIR}/build00.sh"
}

install_prereq
fetch_sources
build_bee2evp
install_tunnel_files

echo "Build finished: ${START_DIR}/${PRODUCT_NAME}"
