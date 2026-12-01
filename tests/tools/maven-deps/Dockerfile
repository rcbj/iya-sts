# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# tests/tools/maven-deps/Dockerfile — THE MAVEN DRIVERS' DEPENDENCIES AS AN
# IMAGE ON THE ghcr.io MIRROR (#2264, 2026-11-30).
#
# Built and pushed by tests/tools/maven-deps.sh (`build`, `publish`) as
# ghcr.io/rcbj/iya-sts/mirror/maven-deps:<hash>, from the repository root as
# context. Its whole content is /m2: a Maven local repository holding
# everything tests/tools/maven-resolve.sh resolves for jscep-driver,
# keycloak-uma-driver and wss4j-driver — the runtime jars, and the
# dependency plugin with everything IT needs — so that tests/Dockerfile's
# three Maven stages build with `mvn -o` and make no request to Maven
# Central.
#
# NOTHING IS PUBLISHED THAT HAS NOT PASSED TWO CHECKS HERE:
#   1. every driver's resolved jars are exactly its jars.sha256 (the same
#      check build.sh makes, so a jar Central served differently is caught
#      at publish time and not first in somebody's build);
#   2. every driver resolves again from a COPY of /m2 with `mvn -o`
#      (MAVEN_OFFLINE_REQUIRED=1) in a RUN with no network at all — the proof
#      that the image is complete, made before anything can depend on it.
#
# The resolve stage runs on the BUILD platform and the result is FROM
# scratch, so a multi-platform push (amd64 and arm64, as the mirror's copies
# are) resolves once and needs no emulation: a jar is the same on both.
#
# Its FROM is the Maven image of tests/Dockerfile's three stages, which
# tests/maven_deps_image.js holds to it, and it is redirected to the mirror
# by the same named context (maven-deps.sh passes it).

FROM --platform=$BUILDPLATFORM maven:3.9.16-eclipse-temurin-21-noble AS resolve
COPY tests/tools/maven-resolve.sh /usr/src/maven-resolve.sh
COPY tests/tools/jscep-driver/pom.xml tests/tools/jscep-driver/jars.sha256 /usr/src/jscep-driver/
COPY tests/tools/keycloak-uma-driver/pom.xml tests/tools/keycloak-uma-driver/jars.sha256 /usr/src/keycloak-uma-driver/
COPY tests/tools/wss4j-driver/pom.xml tests/tools/wss4j-driver/jars.sha256 /usr/src/wss4j-driver/

# Online, into /m2, with maven-resolve.sh's retry and backoff — the one place
# in this repository that is meant to talk to Maven Central. MAVEN_DEPS_DIR
# names a directory that is not there, so it cannot take the offline way.
RUN set -eu; \
    for d in jscep-driver keycloak-uma-driver wss4j-driver; do \
      MAVEN_REPO=/m2 MAVEN_DEPS_DIR=/nonexistent \
        /usr/src/maven-resolve.sh "/usr/src/${d}/pom.xml" "/tmp/lib/${d}"; \
      (cd "/tmp/lib/${d}" && sha256sum -c --strict --quiet "/usr/src/${d}/jars.sha256"); \
      expected="$(awk '{print $2}' "/usr/src/${d}/jars.sha256" | sort)"; \
      present="$(cd "/tmp/lib/${d}" && ls -1 | sort)"; \
      if [ "${expected}" != "${present}" ]; then \
        echo "maven-deps: ${d}'s resolved jars are not its pinned list." >&2; \
        exit 1; \
      fi; \
    done; \
    rm -rf /tmp/lib

# The proof, with no network: offline from a copy, so that the tracking files
# an offline run writes do not land in what is published.
RUN --network=none set -eu; \
    mkdir -p /check && cp -a /m2 /check/m2; \
    for d in jscep-driver keycloak-uma-driver wss4j-driver; do \
      MAVEN_DEPS_DIR=/check MAVEN_OFFLINE_REQUIRED=1 \
        /usr/src/maven-resolve.sh "/usr/src/${d}/pom.xml" "/tmp/lib/${d}"; \
      (cd "/tmp/lib/${d}" && sha256sum -c --strict --quiet "/usr/src/${d}/jars.sha256"); \
    done; \
    rm -rf /check /tmp/lib

FROM scratch
COPY --from=resolve /m2 /m2
LABEL org.opencontainers.image.source="https://github.com/rcbj/iya-sts" \
      org.opencontainers.image.description="Maven repository for the iya-sts tests image's Java drivers (#2264); not runnable"
