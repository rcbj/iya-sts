# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ===========================================================================
# SIMPLESAMLPHP AS AN INTEROPERABILITY PEER (#191).
#
# The official release tarball, pinned by version AND by its sha256 (the
# build fails on one differing byte), under the PHP project's official
# Apache image. A different implementation lineage from Shibboleth, Keycloak
# and pysaml2. One `saml:SP` auth source (config/authsources.php, which says
# why there is no artifact one).
#
# Nothing here is a key: the SP's key pair and SimpleSAMLphp's secret salt
# are made when the container STARTS (entrypoint.sh). The job hands the
# identity provider's metadata to /peer/configure.php, which the
# release's own SAMLParser reads, and SimpleSAMLphp's schema validation of
# every message it receives is on (`debug.validatexml`), so its log — the
# harness's error-and-warning source — names a document that does not
# validate. tests/CLAUDE.md, *THE SAML PEERS*, argues the rest.
#
# SimpleSAMLphp is LGPL-2.1; nothing of it is vendored into this repository.
# ===========================================================================
# THE apt STAGE, IN-LINE OR FROM THE ghcr.io MIRROR (2026-12-09): the
# default is the `-apt` stage below, so a plain build installs in-line; a
# test-stack launcher that has seen its published result passes the named
# context instead and the build talks to no apt mirror (tests/tools/
# dependency-images.sh, .github/apt-images.txt; tests/CLAUDE.md, *THE apt
# STAGES*). The release tarball's download is the `peer-fetch` stage's the
# same way (#2854, *THE fetch STAGES*), on the apt stage's image.
ARG STS_APT_SAML_SIMPLESAMLPHP=peer-apt
ARG STS_FETCH_SAML_SIMPLESAMLPHP=peer-fetch

# Retried: five tries per file inside apt, four whole attempts outside it.
FROM php:8.3-apache AS peer-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update && \
      apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        openssl && \
      break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done && \
    rm -rf /var/lib/apt/lists/*

# Retried whole, four times a minute apart, from a clean destination.
FROM ${STS_APT_SAML_SIMPLESAMLPHP} AS peer-fetch

ARG SSP_VERSION=2.5.3.1
ARG SSP_SHA256=38d81fc60f358b46a58df38617b02f97f57793dcbf8e491c1abcedb6706ffe3c

RUN for i in 1 2 3 4; do \
      rm -f /tmp/ssp.tgz; \
      curl -fsSL -o /tmp/ssp.tgz \
        "https://github.com/simplesamlphp/simplesamlphp/releases/download/v${SSP_VERSION}/simplesamlphp-${SSP_VERSION}-slim.tar.gz" \
      && echo "${SSP_SHA256}  /tmp/ssp.tgz" | sha256sum -c - \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done && \
    mkdir -p /var/simplesamlphp && \
    tar xzf /tmp/ssp.tgz -C /var/simplesamlphp --strip-components=1 && \
    rm /tmp/ssp.tgz

FROM ${STS_FETCH_SAML_SIMPLESAMLPHP}

COPY config.php authsources.php /var/simplesamlphp/config/
COPY saml20-idp-remote.php /var/simplesamlphp/metadata/
COPY peer/ /var/www/peer/
COPY peer.conf /etc/apache2/sites-available/000-default.conf
COPY entrypoint.sh /usr/local/sbin/entrypoint.sh
RUN chmod 0755 /usr/local/sbin/entrypoint.sh

EXPOSE 80
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
