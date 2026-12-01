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
# A build with no C compiler, or no Node headers, SKIPS rather than failing:
# the service still starts. The Workload API socket then reports workload
# attestation as unavailable (and, in product mode, is not served at all —
# `spiffe/spiffe_peer.ts`); the biscuit format refuses every mint and verify
# with STS-GNAP-0321, naming the missing engine.
#
# THE BISCUIT ENGINE IS BUILT HARDENED (#2413): -Wall -Wextra -Werror, the
# stack protector, _FORTIFY_SOURCE=2, -Wformat=2, -Wshadow, -Wconversion.
# Its tests build it again under AddressSanitizer and UBSan, with its
# fuzzers (tests/tools/biscuit-native-check.sh), in the tests image only.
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
  echo "build-native.sh: no C compiler ($CC); no native module is built." \
       "SPIFFE workload attestation will report itself unavailable and" \
       "the biscuit token format will refuse." >&2
  exit 0
fi
if [ ! -f "$INCLUDE/node_api.h" ]; then
  echo "build-native.sh: no Node headers at $INCLUDE; no native module" \
       "is built." >&2
  exit 0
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
       "$BOUT is NOT built, and the biscuit format will refuse." >&2
  exit 0
fi
echo "build-native.sh: compiling $BSC against $INCLUDE (node's OpenSSL)"
# shellcheck disable=SC2046
"$CC" -O2 -std=c11 -fPIC -shared \
      -Wall -Wextra -Werror -Wshadow -Wformat=2 -Wconversion \
      -Wno-sign-conversion \
      -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
      -DNODE_GYP_MODULE_NAME=biscuit -I"$INCLUDE" \
      -o "$BOUT" $(ls "$BSC"/*.c)
# Loading it proves every OpenSSL symbol it names resolves against this
# node binary: a missing export is a load error here, not a first request.
node -e "const m = require('./$BOUT'); \
  if (typeof m.inspect !== 'function') { process.exit(1); } \
  console.log('build-native.sh: $BOUT loads:', Object.keys(m).join(', '));"
