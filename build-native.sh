#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: build-native.sh
#
# THIS SERVICE'S NATIVE MODULES, COMPILED INSIDE AN IMAGE BUILD ONLY
# (#40 phase four, 2026-09-21; the second, #2413, 2026-12-01).
#
# `spiffe/native/peercred.c` reads a Unix socket peer's credentials
# (SO_PEERCRED) and holds a pidfd for it — what SPIFFE workload attestation
# needs and Node cannot do. `common/crypto_impl/biscuit/*.c` is this
# service's own Biscuit v3 engine (the GNAP `biscuit` token format), whose
# signatures are OpenSSL's: it is compiled against the OpenSSL headers node
# ships and links no libcrypto, so its symbols resolve against the node
# binary that loads it — the same libcrypto `common/crypto.js` uses (ASVS
# 5.0.0 11.2.1).
#
# rcbj's rules: nothing compiled is written to the host, so this refuses
# outside an image build, exactly as build-typescript.sh does; and no
# node-gyp or Python — each module is C against Node's own `node_api.h`,
# compiled with the system compiler.
#
# A BUILD THAT CANNOT MAKE BOTH MODULES FAILS (#2413's integration review,
# 2026-12-01). It used to skip when there was no compiler, no Node headers or
# no OpenSSL headers, so an image could ship without `biscuit.node` while the
# `biscuit` format is on by default (`gnap.tokenFormats`), and every biscuit
# would then be refused with STS-GNAP-0321 at run time. Both stages that run
# this script install a compiler, so a skip could only ever hide a broken
# build.
#
# THE BISCUIT ENGINE IS BUILT HARDENED (#2413, and its security review):
# -Wall -Wextra -Werror -Wshadow -Wformat=2 -Wconversion; the stack
# protector, stack-clash protection and control-flow protection (CET on
# x86-64, branch protection on arm64); _FORTIFY_SOURCE=3; linked with full
# RELRO and BIND_NOW and a non-executable stack, stripped, every symbol
# hidden but the N-API entry point. BIND_NOW is what makes the load check at
# the end of this file true: every OpenSSL symbol the addon names is
# resolved when node loads it, here, so a symbol node's binary does not
# export fails the image build instead of killing the process at the first
# call that needs it (lazy binding would defer it to that call). Its tests
# build it again under AddressSanitizer and UBSan, with its fuzzers
# (tests/biscuit_native_sanitized.js), in the tests image only.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -f /.dockerenv ] && [ -z "${STS_IN_IMAGE_BUILD:-}" ]; then
  echo "build-native.sh: this runs inside an image build only (no compiled" \
       "files on the host)." >&2
  exit 1
fi

CC="${CC:-cc}"
NODE_BIN="$(command -v node)"
INCLUDE="$(dirname "$(dirname "$NODE_BIN")")/include/node"

if ! command -v "$CC" >/dev/null 2>&1; then
  echo "build-native.sh: no C compiler ($CC). The native modules are" \
       "required: install gcc and libc6-dev in this stage." >&2
  exit 1
fi
if [ ! -f "$INCLUDE/node_api.h" ]; then
  echo "build-native.sh: no Node headers at $INCLUDE. The native modules" \
       "are required." >&2
  exit 1
fi

# ---- spiffe/native/peercred.node ------------------------------------------
SRC=spiffe/native/peercred.c
OUT=spiffe/native/peercred.node
echo "build-native.sh: compiling $SRC against $INCLUDE"
"$CC" -O2 -Wall -Wextra -Werror -fPIC -shared -std=c11 \
      -DNODE_GYP_MODULE_NAME=peercred -I"$INCLUDE" \
      -o "$OUT" "$SRC"
node -e "const m = require('./$OUT'); \
  if (typeof m.peerCred !== 'function') { process.exit(1); } \
  console.log('build-native.sh: $OUT loads:', Object.keys(m).join(', '));"

# ---- common/crypto_impl/biscuit/biscuit.node ------------------------------
BSC=common/crypto_impl/biscuit
BOUT="$BSC/biscuit.node"
if [ ! -f "$INCLUDE/openssl/evp.h" ]; then
  echo "build-native.sh: node ships no OpenSSL headers at $INCLUDE/openssl;" \
       "$BOUT cannot be built, and the biscuit format would refuse every" \
       "token." >&2
  exit 1
fi
case "$(uname -m)" in
  x86_64) CFI="-fcf-protection=full" ;;
  aarch64|arm64) CFI="-mbranch-protection=standard" ;;
  *) CFI="" ;;
esac
echo "build-native.sh: compiling $BSC against $INCLUDE (node's OpenSSL)"
# shellcheck disable=SC2046,SC2086
"$CC" -O2 -std=c11 -fPIC -shared \
      -Wall -Wextra -Werror -Wshadow -Wformat=2 -Wconversion \
      -Wno-sign-conversion \
      -fstack-protector-strong -fstack-clash-protection $CFI \
      -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
      -fvisibility=hidden \
      -Wl,-z,relro,-z,now,-z,noexecstack -s \
      -DNODE_GYP_MODULE_NAME=biscuit -I"$INCLUDE" \
      -o "$BOUT" $(ls "$BSC"/*.c)
# The link flags are checked, not assumed: BIND_NOW (every symbol resolved
# at load), GNU_RELRO, a stack that is not executable, and no symbol of the
# engine's own exported (-fvisibility=hidden leaves the N-API entry point,
# which node_api.h marks visible).
if command -v readelf >/dev/null 2>&1; then
  readelf -d "$BOUT" | grep -Eq 'FLAGS.*BIND_NOW|BIND_NOW' || {
    echo "build-native.sh: $BOUT is not linked BIND_NOW." >&2; exit 1; }
  readelf -lW "$BOUT" | grep -q 'GNU_RELRO' || {
    echo "build-native.sh: $BOUT has no RELRO segment." >&2; exit 1; }
  readelf -lW "$BOUT" | grep 'GNU_STACK' | grep -q 'RWE' && {
    echo "build-native.sh: $BOUT asks for an executable stack." >&2; exit 1; }
  if readelf --dyn-syms -W "$BOUT" | awk '$5 == "GLOBAL" && $7 != "UND"' \
       | grep -q ' bsc_'; then
    echo "build-native.sh: $BOUT exports engine symbols." >&2
    exit 1
  fi
else
  echo "build-native.sh: no readelf; the link flags are not checked." >&2
  exit 1
fi
# Loading it proves every OpenSSL symbol it names resolves against this
# node binary, eagerly (BIND_NOW): a missing export is a load error here,
# not a first request.
node -e "const m = require('./$BOUT'); \
  if (typeof m.inspect !== 'function') { process.exit(1); } \
  console.log('build-native.sh: $BOUT loads:', Object.keys(m).join(', '));"
