#!/usr/bin/env bash
# Compila o OpenSSL 3.5+ usado na sonda X25519MLKEM768.
# Não substitui a libssl da distribuição: instala só o CLI em /opt/openssl.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/versions.env
source "${HERE}/versions.env"

PREFIX="${OPENSSL_PREFIX:-/opt/openssl}"
WORKDIR="${1:-/tmp/openssl-src}"
jobs="$(nproc)"
if [[ "$jobs" -gt 4 ]]; then jobs=4; fi

mkdir -p "$WORKDIR"
cd "$WORKDIR"
curl -fsSL --retry 3 -o openssl.tar.gz \
    "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"
echo "${OPENSSL_SHA256}  openssl.tar.gz" | sha256sum -c
tar -xzf openssl.tar.gz
cd "openssl-${OPENSSL_VERSION}"
./config --prefix="$PREFIX" --openssldir="$PREFIX" no-shared
make -j"$jobs"
make install_sw
"$PREFIX/bin/openssl" version
"$PREFIX/bin/openssl" list -tls1_3 -tls-groups | grep -q X25519MLKEM768
