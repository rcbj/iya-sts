#!/bin/bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# SAMBA, BUILT FOR ITS RAW KERBEROS TESTS (#204).
#
# Run in the `samba-krb5` stage of tests/Dockerfile, never on a host. Samba is
# GPL-3.0, so it is NEVER VENDORED here: the release tarball is fetched at a
# pinned version, checked by sha256, built into /opt/samba, and the runner
# copies that prefix whole. Nothing of Samba is in git.
#
# WHY A BUILD AND NOT ubuntu's python3-samba: the distribution package ships
# the Python bindings without python/samba/tests/krb5, and the test tree must
# match the bindings it imports (samba.dcerpc.krb5pac and friends change
# between releases). So the pair comes from one tarball.
#
# The AD DC is built too (the default), because kdc_base_test.py imports
# samba.samdb, samba.dsdb and samba.join at load; without them not one of the
# KDCBaseTest classes could even be imported to establish that it does not
# apply. Nothing here RUNS a DC.
set -euo pipefail
OUT="${1:-/opt/samba}"
SAMBA_VERSION=4.25.0
SAMBA_SHA256=2e2cb7296833b35b8f7a7fb76045e0c57adc0c2cd03264b37df5d58e40f28437
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
cd "$WORK"
# THE TARBALL IS FETCHED FROM THE FIRST SOURCE THAT ANSWERS (2026-12-17).
# download.samba.org refused every connection for hours that day and failed
# every PR's build and openapi-breaking job. A mirror is as good as the origin
# here, because the bytes are held to SAMBA_SHA256 whichever answered: a
# source that serves anything else is skipped, not trusted. GWDG's mirror
# served the identical file when this was written.
SAMBA_SOURCES=(
  "https://download.samba.org/pub/samba/stable"
  "https://ftp.gwdg.de/pub/samba/stable"
)
# Every download is retried here, four attempts a minute apart over both
# sources, and nothing else is (#2854): the build below runs once, so a compile
# error fails in minutes rather than after four builds. The trap removes
# WORK however the script ends, so a failed run leaves nothing in a layer.
fetched=""
for try in 1 2 3 4; do
  for base in "${SAMBA_SOURCES[@]}"; do
    rm -f samba.tgz
    if curl -fsSL --retry 3 --retry-all-errors --connect-timeout 20 \
         -o samba.tgz "${base}/samba-${SAMBA_VERSION}.tar.gz" &&
       echo "${SAMBA_SHA256}  samba.tgz" | sha256sum -c --quiet -; then
      fetched="$base"
      break
    fi
    echo "build-samba: ${base} did not serve samba-${SAMBA_VERSION}" \
         "with the pinned sha256; trying the next source." >&2
  done
  [ -n "$fetched" ] && break
  if [ "${try}" = 4 ]; then
    echo "build-samba: no source served samba-${SAMBA_VERSION} with the" \
         "pinned sha256; giving up." >&2
    exit 1
  fi
  sleep 60
done
echo "build-samba: samba-${SAMBA_VERSION} from ${fetched}"
tar xzf samba.tgz
cd "samba-${SAMBA_VERSION}"
./configure --prefix="$OUT" --without-systemd --disable-cups \
  --disable-iprint --disable-glusterfs --disable-cephfs --disable-cephrgw \
  --without-gpgme --without-pam --without-libunwind --disable-spotlight \
  --disable-avahi --without-regedit --disable-wsp --without-winexe \
  >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null
mkdir -p "$OUT/licenses"
cp COPYING "$OUT/licenses/samba.COPYING"
echo "$SAMBA_VERSION" > "$OUT/SAMBA_VERSION"
PY="$(ls -d "$OUT"/lib/python3*/site-packages)"
test -f "$PY/samba/tests/krb5/raw_testcase.py"
PYTHONPATH="$PY" python3 -c 'import samba.tests.krb5.kdc_base_test'
# THE RUNTIME PACKAGES the runner must install for this prefix: every shared
# library its binaries and modules link, outside the prefix, resolved to the
# Debian package that owns it. Written here, where the build knows, so the
# runner's list cannot drift from what was linked (a library soname in a
# hand-kept list changes with the base image).
find "$OUT" -type f \( -name '*.so*' -o -perm -u+x \) -print0 \
  | { xargs -0 ldd 2>/dev/null || true; } | awk '/=> \//{print $3}' \
  | sort -u | { grep -v "^$OUT/" || true; } | xargs -r readlink -f \
  | sort -u | { xargs -r dpkg -S 2>/dev/null || true; } \
  | cut -d: -f1 | tr ',' '\n' | tr -d ' ' | sort -u \
  > "$OUT/RUNTIME_PACKAGES"
test -s "$OUT/RUNTIME_PACKAGES"
rm -rf "$WORK"
