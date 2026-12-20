#!/usr/bin/env bash
# Installs what the project needs on macOS (tested target: macOS 11 Big Sur, Intel, 4 GB RAM).
#   1. Xcode Command Line Tools (clang++, make, SQLite headers)
#   2. OpenSSL 3.5 LTS built from the official source into ~/.local/openssl-3.5
# Homebrew is not used: Big Sur is no longer supported by Homebrew, which then compiles
# everything from source and often fails. The Makefile finds ~/.local/openssl-3.5 by itself.
#
# Usage:  bash scripts/setup_macos.sh
# Time:   about 15-30 minutes on a 2014 dual-core MacBook (mostly compiling OpenSSL), once.
set -euo pipefail

OPENSSL_VERSION="3.5.10"
OPENSSL_SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
PREFIX="${HOME}/.local/openssl-3.5"
URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"

step() { printf '\n==> %s\n' "$*"; }

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "This script is for macOS. On Ubuntu/Debian run:"
    echo "  sudo apt install build-essential libssl-dev libsqlite3-dev"
    exit 1
fi

step "1/3 Xcode Command Line Tools"
if ! xcode-select -p >/dev/null 2>&1; then
    echo "Installing Command Line Tools: accept the dialog that appears, wait for it to finish,"
    echo "then run this script again."
    xcode-select --install || true
    exit 1
fi
clang++ --version | head -n 1

step "2/3 OpenSSL ${OPENSSL_VERSION}"
if [[ -f "${PREFIX}/include/openssl/opensslv.h" && -f "${PREFIX}/lib/libcrypto.a" ]]; then
    echo "Already installed in ${PREFIX}"
else
    WORK="$(mktemp -d)"
    trap 'rm -rf "${WORK}"' EXIT
    echo "Downloading ${URL}"
    curl -fL --retry 3 -o "${WORK}/openssl.tar.gz" "${URL}"
    echo "${OPENSSL_SHA256}  ${WORK}/openssl.tar.gz" | shasum -a 256 -c -
    tar -xzf "${WORK}/openssl.tar.gz" -C "${WORK}"
    cd "${WORK}/openssl-${OPENSSL_VERSION}"
    # Static libraries only (no-shared): the server binary then needs no extra .dylib at run time.
    # no-tests/no-docs: skip what we do not need, to save time and memory on a small machine.
    ./Configure --prefix="${PREFIX}" --openssldir="${PREFIX}/ssl" \
        no-shared no-tests no-docs
    # Two jobs only: the machine has 2 cores and 4 GB RAM.
    make -j2
    make install_sw
    cd - >/dev/null
fi
"${PREFIX}/bin/openssl" version

step "3/3 SQLite"
SDK="$(xcrun --show-sdk-path)"
if [[ -f "${SDK}/usr/include/sqlite3.h" ]]; then
    echo "Using the SQLite shipped with macOS (${SDK})"
else
    echo "sqlite3.h not found in the SDK; reinstall the Command Line Tools." >&2
    exit 1
fi

step "Done. Next:"
echo "  cd project_02_source && make && make test"
