# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ===========================================================================
# iya-sts-companion (#594): the click-through demonstrations, played by a
# separate party in front of the service. companion/CLAUDE.md argues it.
#
# Built from THIS directory (`context: ./companion` in docker-compose.yml),
# so nothing of the service is in it and nothing of it is in the service:
# the service's own Dockerfile removes `companion/` from its copy of the
# tree. Three pinned dependencies, installed from the committed lockfile;
# the optional native build bunyan offers is skipped. The node image the
# service and the test peer are built on.
#
# TWO STAGES SINCE #595. The Kerberos demonstration's acceptor is MIT
# Kerberos's GSS-API through the `kerberos` package, a native module: it is
# BUILT FROM SOURCE here (`npm_config_build_from_source`, so its install
# script compiles with node-gyp rather than downloading a prebuilt binary
# from GitHub), against Debian's MIT headers, and the final image carries
# the runtime libraries only — no compiler.
# ===========================================================================
# THE apt STAGE, IN-LINE OR FROM THE ghcr.io MIRROR (2026-12-09): the
# default is the `-apt` stage below, so a plain build installs in-line; a
# test-stack launcher that has seen its published result passes the named
# context instead and the build talks to no apt mirror (tests/tools/
# dependency-images.sh, .github/apt-images.txt; tests/CLAUDE.md, *THE apt
# STAGES*).
ARG STS_APT_COMPANION_BUILD=build-apt
ARG STS_APT_COMPANION_RUNTIME=runtime-apt
# AND ITS npm INSTALL THE SAME WAY (#2854, 2026-12-17): `build-npm` below,
# or its published result (.github/npm-images.txt) when a launcher has seen
# it, so the build asks the registry nothing. It is built ON `build-apt`, so
# the `kerberos` module is compiled against the headers and the node of the
# stage it always was, and the image's tag covers that stage's text too.
ARG STS_NPM_COMPANION_BUILD=build-npm

# Retried, here and in `runtime-apt`: five tries per file inside apt, four
# whole attempts outside it.
FROM node:24.22.1-bookworm-slim AS build-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update && \
      apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        python3 make g++ libkrb5-dev && \
      break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done && \
    rm -rf /var/lib/apt/lists/*

FROM ${STS_APT_COMPANION_BUILD} AS build-npm
WORKDIR /usr/src/companion
COPY package.json package-lock.json ./
RUN for i in 1 2 3 4; do \
      npm_config_build_from_source=true \
      npm ci --omit=dev --omit=optional --no-audit --no-fund && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done && \
    npm cache clean --force
FROM ${STS_NPM_COMPANION_BUILD} AS build

# The MIT Kerberos runtime the acceptor loads (libgssapi_krb5.so.2, with
# libkrb5 and libcom_err). No krb5.conf: an acceptor holding a keytab asks
# no KDC.
FROM node:24.22.1-bookworm-slim AS runtime-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update && \
      apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        libgssapi-krb5-2 && \
      break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done && \
    rm -rf /var/lib/apt/lists/*

FROM ${STS_APT_COMPANION_RUNTIME}
WORKDIR /usr/src/companion
COPY --from=build /usr/src/companion/node_modules ./node_modules
COPY package.json package-lock.json *.js ./

# Not root: the companion holds nothing but sessions in memory and its
# keytab in a temporary file only it can read, and reads nothing but its
# environment (and the CA file, when one is mounted).
USER node
ENV COMPANION_PORT=9700
EXPOSE 9700 8888
CMD ["node", "companion.js"]
