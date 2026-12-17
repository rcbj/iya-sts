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

FROM ${STS_SCHEMA_BASE}

# One RUN, for the reason tests/Dockerfile gives: a stale `apt-get update` layer.
RUN apt-get -o Acquire::Retries=5 update \
  && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
       postgresql postgresql-contrib \
       mariadb-server mariadb-client haproxy iproute2 util-linux openssl \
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
