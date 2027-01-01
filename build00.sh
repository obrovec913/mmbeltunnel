#!/bin/bash
# ---------------------------------------------------------------------------
# Compile mmbeltunnel and build a Debian package.
# Expects the bee2evp/OpenSSL build in INSTALL_DIR (see buildTunnel.sh).
# ---------------------------------------------------------------------------
set -euo pipefail

export START_DIR="${START_DIR:-$(pwd)}"
export PRODUCT_NAME="${PRODUCT_NAME:-mmbeltunnel}"
export PRODUCT_VERSION="${PRODUCT_VERSION:-3.0}"
export INSTALL_DIR="${INSTALL_DIR:-/opt/${PRODUCT_NAME}}"
PRODUCT_DEBARCH="$(dpkg --print-architecture)"

cd "${START_DIR}"

gcc -O2 -Wall -Wextra -std=c11 \
    -I"${INSTALL_DIR}/include" \
    -o "${PRODUCT_NAME}" tunnel.c \
    -L"${INSTALL_DIR}/lib" \
    -lssl -lcrypto -lconfig -lpthread -ldl \
    -Wl,-rpath,"${INSTALL_DIR}/lib"

rm -rf package
mkdir -p package/usr/bin
mkdir -p package/DEBIAN
mkdir -p "package/opt/${PRODUCT_NAME}"

cp "${PRODUCT_NAME}" package/usr/bin/
cp -r "${INSTALL_DIR}"/* "package/opt/${PRODUCT_NAME}/"

cat << DEB_CONTROL > package/DEBIAN/control
Package: ${PRODUCT_NAME}
Version: ${PRODUCT_VERSION}
Architecture: ${PRODUCT_DEBARCH}
Maintainer: mmbeltunnel authors
Depends: libconfig9 | libconfig-dev
Description: BTLS TCP tunnel (bee2evp)
 A TCP tunnel protected by BTLS (STB 34.101.65 / STB 34.101.90)
 ciphersuites provided by the bee2evp OpenSSL engine.
DEB_CONTROL

dpkg-deb --build package "${PRODUCT_NAME}_${PRODUCT_VERSION}_${PRODUCT_DEBARCH}.deb"
echo "Package: ${START_DIR}/${PRODUCT_NAME}_${PRODUCT_VERSION}_${PRODUCT_DEBARCH}.deb"
