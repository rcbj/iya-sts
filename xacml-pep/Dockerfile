# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ===========================================================================
# THE REMOTE XACML POLICY ENFORCEMENT POINT — A RUST BINARY SINCE #444.
#
# **THE BUILD CONTEXT IS THE REPOSITORY ROOT, NOT THIS DIRECTORY**, so this
# image is built from the one copy of the engine in the tree — now the
# `sts-xacml` crate of the Rust workspace in `rust/`, which the runtime uses
# too — and cannot drift from it.
#
#   docker build -f xacml-pep/Dockerfile -t rcbj/xacml-pep .
#
# The Node container this replaces COPIED seven engine modules one by one,
# and `tests/xacml_pep.js` held that list to `engine.js`'s. A Cargo build has
# no such list to keep: the binary links exactly the crates `xacml-pep`
# depends on, and a crate it does not depend on cannot be loaded by it — the
# property the Node shim existed to prove ("the engine is a library with no
# identity service in it") is now the crate graph.
#
# OpenSSL is built from source into the binary (the `openssl` crate's
# `vendored` feature, rust/DESIGN.md D5), so the runtime image needs no libssl
# and serves every certificate the realm's `pep-tls` CA can issue.
# ===========================================================================

# ---------------------------------------------------------------------------
# AND ITS INVENTORY, A CycloneDX SBOM (#2220, ASVS 5.0.0 15.1.2).
#
# The binary links every crate it uses, OpenSSL among them, so an image scan
# that reads the operating system's packages sees none of them. The build
# stage writes `cargo cyclonedx`'s SBOM of the `xacml-pep` package — every
# crate of its graph at the version Cargo.lock holds, build dependencies
# included — and the image carries it at /usr/src/pep/sbom.cdx.json, beside
# the service image's own. The OpenSSL built in is the `openssl-src`
# component, whose version carries the OpenSSL release after its `+`
# (300.6.1+3.6.3 is OpenSSL 3.6.3); tests/xacml_pep.js holds
# docs/v1.2.0/risky-components.md to that version. The tool is pinned and
# installed `--locked`, in a layer of its own so a source change does not
# rebuild it. Advisories in Cargo.lock are the daily workflow's `cargo audit`
# (.github/workflows/dependency-windows.yml, rust/.cargo/audit.toml).
# ---------------------------------------------------------------------------
# THE apt STAGE, IN-LINE OR FROM THE ghcr.io MIRROR (2026-12-09): the
# default is the `-apt` stage below, so a plain build installs in-line; a
# test-stack launcher that has seen its published result passes the named
# context instead and the build talks to no apt mirror (tests/tools/
# dependency-images.sh, .github/apt-images.txt; tests/CLAUDE.md, *THE apt
# STAGES*).
ARG STS_APT_XACML_PEP_RUNTIME=runtime-apt
FROM rust:1.97-bookworm AS build
WORKDIR /usr/src/rust
RUN cargo install cargo-cyclonedx --version 0.5.9 --locked
COPY rust/ ./
RUN cargo build --release --locked -p xacml-pep \
 && cargo cyclonedx --manifest-path bins/xacml-pep/Cargo.toml \
      --format json --spec-version 1.5 \
 && test -s bins/xacml-pep/xacml-pep.cdx.json

# The only package: the system anchors, for a PDP whose certificate a public
# CA issued. PEP_TLS_CA (or PEP_TLS_INSECURE) is what the suite uses.
# Retried: five tries per file inside apt, four whole attempts outside it.
FROM debian:bookworm-slim AS runtime-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
           ca-certificates \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*

FROM ${STS_APT_XACML_PEP_RUNTIME}
WORKDIR /usr/src/pep
COPY --from=build /usr/src/rust/target/release/xacml-pep /usr/local/bin/xacml-pep
COPY --from=build /usr/src/rust/bins/xacml-pep/xacml-pep.cdx.json ./sbom.cdx.json

# THE VERSION, M.N.O.<build>, STAMPED AT BUILD TIME by the binary itself
# (`sts-core::version`, a port of common/version.js, under the same rules,
# #1317): the release is the one VERSION file the service reads too, and the
# build number is the UTC build instant unless STS_RELEASE=true names one in
# BUILD_NUMBER — the same two build arguments the service's Dockerfile takes,
# so the PEP and the service built as one release report one version
# (`--build-arg STS_RELEASE=true --build-arg BUILD_NUMBER=0`, 1.0.0.0). A
# release flag without a valid number fails this RUN; without the flag
# BUILD_NUMBER is ignored. The commit and the build instant are recorded
# beside it. `version.json` is in the working directory, where the binary
# looks for it and where CI reads it. STS_VERSION_RELEASE (2026-11-11), the
# third argument the service's Dockerfile takes, is the release a build of
# main stamps in place of VERSION's (M.N.O exactly, or this RUN fails with
# STS-CORE-0175); empty, the default, it is VERSION's.
COPY VERSION ./VERSION
ARG GIT_COMMIT=
ARG STS_RELEASE=
ARG BUILD_NUMBER=
ARG STS_VERSION_RELEASE=
RUN GIT_COMMIT="${GIT_COMMIT}" STS_RELEASE="${STS_RELEASE}" \
    BUILD_NUMBER="${BUILD_NUMBER}" \
    STS_VERSION_RELEASE="${STS_VERSION_RELEASE}" \
    xacml-pep --stamp . && cat version.json

LABEL org.opencontainers.image.source="https://github.com/rcbj/iya-sts" \
      org.opencontainers.image.title="iya-sts-xacml-pep" \
      org.opencontainers.image.description="IYA STS remote XACML policy enforcement point: pulls policy from the STS and decides locally (port 9090)" \
      org.opencontainers.image.licenses="BUSL-1.1" \
      org.opencontainers.image.revision="${GIT_COMMIT}" \
      io.artifacthub.package.readme-url="https://raw.githubusercontent.com/rcbj/iya-sts/main/README.md" \
      io.artifacthub.package.logo-url="https://raw.githubusercontent.com/rcbj/iya-sts/main/docs/logo.png" \
      io.artifacthub.package.license="BUSL-1.1" \
      io.artifacthub.package.keywords="xacml,pep,authorization,policy,iya-sts"

EXPOSE 9090
EXPOSE 9443
# The reverse proxy (#1760), plain and HTTPS: xacml-pep/CLAUDE.md.
EXPOSE 9180
EXPOSE 9543

# LIVENESS ONLY, never whether the policy is current: a PEP holding a stale
# copy is working, and failing on staleness would turn a PDP outage into a
# restart loop. The binary asks its own /healthcheck — there is no node or
# curl in this image.
HEALTHCHECK --interval=10s --timeout=5s --retries=5 --start-period=10s \
  CMD ["xacml-pep", "--healthcheck"]

CMD ["xacml-pep"]
