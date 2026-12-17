#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# tests/tools/maven-resolve.sh — THE ONE MAVEN RESOLUTION THE TWO JAVA
# DRIVERS MAKE (#2264 on develop, 2026-11-30; ported to 1.1.x 2026-12-17).
#
#   maven-resolve.sh <pom.xml> <output lib dir>
#
# Copies the pom's runtime jars into <output lib dir> with
# maven-dependency-plugin's copy-dependencies — what jscep-driver's and
# keycloak-uma-driver's build.sh each ran inline until the port, and what
# develop's tests/tools/maven-deps/Dockerfile runs to fill the deps image
# 1.1.x reads (tests/tools/maven-deps.sh says why it is develop's). It is ONE
# file so that the image and the builds cannot ask Maven for different
# things: the plugin's version below is one of the inputs of the deps image's
# tag, and a second copy of it in a build.sh is the drift that would make
# `mvn -o` miss.
#
# TWO WAYS, CHOSEN BY WHAT IS THERE, never by a switch a caller can forget:
#
#  * OFFLINE, when ${MAVEN_DEPS_DIR}/m2 is a directory (the deps image,
#    ghcr.io/rcbj/iya-sts/mirror/maven-deps:<hash>, bind-mounted by
#    tests/Dockerfile's Maven stages). `mvn -o` against it: no request to
#    Maven Central at all, and a missing artifact is a build failure naming
#    it — which is the proof that the image is complete, not a reason to go
#    online. The mount is read-write with its writes discarded (`rw` on a
#    bind mount), because Maven writes its tracking files even offline.
#
#  * ONLINE, when it is not: the deps image for this hash is not published
#    (on 1.1.x: a change to either driver's pom.xml or jars.sha256, the
#    Maven image's tag or the plugin's version, for which no image is ever
#    published, since 1.1.x has no maven-deps workflow), or the build was
#    started with neither the build arg nor the context
#    (deploy/aws/run-suite.sh, a bare `docker build`). Central rate-limits
#    (HTTP 429: #2264's two lost runs, 2026-11-24/25), so the resolution is
#    retried with exponential backoff — the resolver's own retries for 429
#    and 503 (which honour Retry-After) inside, and up to
#    MAVEN_RESOLVE_ATTEMPTS whole attempts outside, 30 s doubling to 8 min,
#    each keeping what the last one downloaded. --strict-checksums fails on
#    a jar whose .sha1 does not match rather than warning.
#
# MAVEN_OFFLINE_REQUIRED=1 refuses the online way: for a check that the
# deps image is enough, and for nothing a routine build sets.
#
# The jars are held to jars.sha256 by the caller (each build.sh), exactly as
# before; this file decides only where they come from.
set -euo pipefail

# THE PLUGIN, by full coordinates so that no prefix or metadata lookup is
# needed offline. Read by tests/tools/maven-deps.sh (the tag) and by
# tests/maven_deps_image.js (every pom pins the same version).
DEPENDENCY_PLUGIN_VERSION=3.8.1
DEPENDENCY_PLUGIN="org.apache.maven.plugins:maven-dependency-plugin:${DEPENDENCY_PLUGIN_VERSION}"

POM="${1:?usage: maven-resolve.sh <pom.xml> <output lib dir>}"
LIB="${2:?usage: maven-resolve.sh <pom.xml> <output lib dir>}"
DEPS="${MAVEN_DEPS_DIR:-/maven-deps}"
M2="${MAVEN_REPO:-/tmp/m2}"
ATTEMPTS="${MAVEN_RESOLVE_ATTEMPTS:-5}"

resolveOnce()
{
  echo "Entering resolveOnce()." >&2
  local repo="$1"
  shift
  if mvn -B -q -f "${POM}" -Dmaven.repo.local="${repo}" "$@" \
       "${DEPENDENCY_PLUGIN}:copy-dependencies" \
       -DincludeScope=runtime -DoutputDirectory="${LIB}";
  then
    echo "Leaving resolveOnce()." >&2
    return 0
  fi
  echo "Leaving resolveOnce(). Maven failed." >&2
  return 1
}

main()
{
  echo "Entering main()." >&2
  mkdir -p "${LIB}"
  if [ -d "${DEPS}/m2" ];
  then
    echo "maven-resolve: ${POM} OFFLINE from the deps image (${DEPS}/m2)." >&2
    resolveOnce "${DEPS}/m2" -o
    echo "Leaving main(). Offline." >&2
    return 0
  fi
  if [ "${MAVEN_OFFLINE_REQUIRED:-0}" = "1" ];
  then
    echo "maven-resolve: no deps image at ${DEPS}/m2 and" \
         "MAVEN_OFFLINE_REQUIRED=1; refusing to go to Maven Central." >&2
    echo "Leaving main(). Refused." >&2
    return 1
  fi
  echo "maven-resolve: ${POM} ONLINE (no deps image at ${DEPS}/m2):" \
       "Maven Central, up to ${ATTEMPTS} attempts with backoff." >&2
  local n=1 wait=30
  while :
  do
    if resolveOnce "${M2}" --strict-checksums \
         -Daether.connector.http.retryHandler.count=5 \
         -Daether.connector.http.retryHandler.interval=10000 \
         -Daether.connector.http.retryHandler.serviceUnavailable=429,503;
    then
      echo "Leaving main(). Online, attempt ${n}." >&2
      return 0
    fi
    if [ "${n}" -ge "${ATTEMPTS}" ];
    then
      echo "maven-resolve: gave up after ${n} attempts." >&2
      echo "Leaving main(). Failed." >&2
      return 1
    fi
    # Jitter, so two stages that failed together do not retry together.
    local sleepFor=$((wait + RANDOM % 10))
    echo "maven-resolve: attempt ${n} failed; retrying in ${sleepFor}s." >&2
    sleep "${sleepFor}"
    n=$((n + 1))
    wait=$((wait * 2))
  done
}

main
