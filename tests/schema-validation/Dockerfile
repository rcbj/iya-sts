# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# THE ONE CONTAINER THE schema-validation MODE RUNS IN (#1353). The tests image
# brings the compiled service, the jobs, Chrome and Selenium; this adds what the
# compose stacks run as containers of their own. tests/schema-validation/run.sh
# builds both.
ARG STS_SCHEMA_BASE=iya-sts-schema-base:local
# The two SDKs below, installed in a stage of their own (#2854, 2026-12-17),
# `sdks-npm`, and copied from whichever stage this ARG names: that stage by
# default, or its published result (npm/schema-validation-sdks) when
# run.sh has seen it (.github/npm-images.txt). Nothing in either SDK's tree
# has an install script, so the slim node image installs them as the
# tests image's node would; the versions are whatever the registry answered
# when the stage last ran, as they always were, and with the image that is
# when it was published.
ARG STS_NPM_SCHEMA_VALIDATION_SDKS=sdks-npm
# The stores' and the balancer's packages (#2854, phase 4), the same
# arrangement for apt: `stores-apt` by default, or its published result
# (apt/schema-validation-stores) when run.sh has seen it
# (.github/apt-images.txt; tests/CLAUDE.md, *THE apt STAGES*). See the
# stage for why it DOWNLOADS rather than installs.
ARG STS_APT_SCHEMA_VALIDATION_STORES=stores-apt
FROM node:24.22.1-bookworm-slim AS sdks-npm
RUN mkdir -p /opt/sts-sdks && cd /opt/sts-sdks \
  && npm init -y > /dev/null \
  && for i in 1 2 3 4; do \
       npm install --omit=dev node-vault mysql2 && break; \
       if [ "$i" = 4 ]; then exit 1; fi; \
       sleep 60; \
     done \
  && npm cache clean --force
FROM ${STS_NPM_SCHEMA_VALIDATION_SDKS} AS sdks

# THE PACKAGES ARE DOWNLOADED HERE AND INSTALLED BELOW, because this image is
# FROM the tests image, which is built on this machine from this tree: an
# `-apt` stage has to be FROM a mirrored base so that its tag can name what
# it holds, and an installed tree cannot be copied onto another image's
# (dpkg's status, /etc, the maintainer scripts' users and links). So this
# stage is the tests image's own base, ubuntu:latest (tests/Dockerfile's
# `runner-apt`), and keeps what `apt-get update` fetched and every .deb the
# install needs on THAT base, which is a superset of what it needs on the
# tests image, whose packages are the base's and more. The stage below
# installs from them and asks no mirror anything. The list is written
# here once, in /debs/packages.txt, and read below.
# Retried: five tries per file inside apt, four whole attempts outside it.
FROM ubuntu:latest AS stores-apt
RUN mkdir -p /debs \
  && echo "postgresql postgresql-contrib mariadb-server mariadb-client" \
       "haproxy iproute2 util-linux openssl" > /debs/packages.txt \
  && for i in 1 2 3 4; do \
       apt-get -o Acquire::Retries=5 update \
       && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
            --download-only -o Dir::Cache::Archives=/debs/ \
            $(cat /debs/packages.txt) \
       && break; \
       if [ "$i" = 4 ]; then exit 1; fi; \
       sleep 60; \
     done \
  && rm -rf /debs/partial /debs/lock
FROM ${STS_APT_SCHEMA_VALIDATION_STORES} AS stores

FROM ${STS_SCHEMA_BASE} AS schema-validation

# One RUN, for the reason tests/Dockerfile gives: a stale `apt-get update`
# layer. The index and the .debs are `stores`' and are MOUNTED, not copied,
# so neither is in a layer of this image; the index is copied in for the
# install and removed with it, as the online install's was. `--no-download`
# is what makes it ask no mirror. If the tests image was built on a base the
# stage was not (its packages from a newer index than the stage's, which
# then wants a .deb the stage did not fetch), the offline install refuses
# and the online one runs, retried, as it did before #2854: slower, never
# broken.
RUN --mount=type=bind,from=stores,source=/,target=/apt-in,rw \
  cp -a /apt-in/var/lib/apt/lists/. /var/lib/apt/lists/ \
  && if ! apt-get -o Acquire::Retries=5 -o Dir::Cache::Archives=/apt-in/debs/ \
            install -y --no-install-recommends --no-download \
            $(cat /apt-in/debs/packages.txt); then \
       for i in 1 2 3 4; do \
         apt-get -o Acquire::Retries=5 update \
         && apt-get -o Acquire::Retries=5 install -y \
              --no-install-recommends $(cat /apt-in/debs/packages.txt) \
         && break; \
         if [ "$i" = 4 ]; then exit 1; fi; \
         sleep 60; \
       done; \
     fi \
  && rm -rf /var/lib/apt/lists/* \
  && mkdir -p /openbao/file /openbao/client /openbao/startup /run/secrets \
  && ln -s /openbao/client /run/secrets/openbao \
  && ln -s /openbao/startup /run/secrets/openbao-startup

COPY --from=openbao/openbao:latest /usr/bin/bao /usr/local/bin/bao

# Deliberately not dependencies of the service (common/secrets.js,
# persistence/sql_dialect.js), and optional peers, so `npm install` inside this
# tree does nothing and says "up to date". The service image's arrangement: a
# prefix of their own outside the tree, and NODE_PATH.
COPY --from=sdks /opt/sts-sdks /opt/sts-sdks
ENV NODE_PATH=/opt/sts-sdks/node_modules:${NODE_PATH}

CMD [ "./tests/schema-validation/in-container.sh" ]
