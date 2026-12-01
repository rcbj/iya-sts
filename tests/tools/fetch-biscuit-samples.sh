#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: tests/tools/fetch-biscuit-samples.sh
#
# ===========================================================================
# THE BISCUIT CONFORMANCE SAMPLES, FETCHED AT TESTS-IMAGE BUILD TIME AND
# PINNED BY SHA-256 (#2413).
#
# biscuit-auth/biscuit's samples/current/ (Apache-2.0): 38 tokens and
# samples.json, which gives each token's blocks as Datalog, the authorizer
# code each validation runs, its expected result (failures included) and
# its revocation identifiers. tests/biscuit_native_*.js hold this service's
# own Biscuit engine (common/crypto_impl/biscuit/) to them.
#
# samples.json carries the samples' ROOT PRIVATE KEY, and this repository
# commits no key material, so the files are downloaded here, at a pinned
# commit, each checked against tests/tools/biscuit-samples.sha256; a file
# whose digest differs FAILS THE BUILD.
#
# Usage: fetch-biscuit-samples.sh <list> <destination directory>
# ===========================================================================
set -euo pipefail

LIST="${1:?usage: fetch-biscuit-samples.sh <list> <destination>}"
DEST="${2:?usage: fetch-biscuit-samples.sh <list> <destination>}"
COMMIT=b3d3fe2d744ea8ee964ab0eba96dbc8c9bde1639
BASE="https://raw.githubusercontent.com/biscuit-auth/biscuit/$COMMIT"

mkdir -p "$DEST"
count=0
while read -r sum name; do
  case "$sum" in
    ''|'#'*) continue ;;
  esac
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 \
       -o "$DEST/$name" "$BASE/samples/current/$name"
  got="$(sha256sum "$DEST/$name" | cut -d' ' -f1)"
  if [ "$got" != "$sum" ]; then
    echo "fetch-biscuit-samples.sh: $name is $got, pinned $sum" >&2
    exit 1
  fi
  count=$((count + 1))
done < "$LIST"
echo "fetch-biscuit-samples.sh: $count files at $COMMIT, each checked"
