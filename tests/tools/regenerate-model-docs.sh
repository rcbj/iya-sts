#!/bin/bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# tests/tools/regenerate-model-docs.sh — WRITES THE MODEL READING PAGES.
#
# A change to the directory or persistence model owes this, in the same
# change: tests/model_directory.js and tests/model_postgres.js fail when
# the committed pages or TypeSpec differ. It runs in the tests image,
# because the emitter is compiled only in an image build. It writes
#
#   postgres/schema.sql
#   mariadb/schema.sql
#   types/domain.generated.d.ts
#   types/api.generated.d.ts
#   common/domain_classes.ts
#   rust/crates/sts-model/src/generated/{domain,api}.rs
#   rust/crates/sts-model-base/src/generated/unions.rs
#   rust/crates/sts-model-*/ (the crates the API types are split across,
#     models/lib/rust_lib.mjs's planCrates(): each one's Cargo.toml,
#     src/lib.rs and src/generated/api.rs)
#   rust/crates/sts-store/src/generated/persistence.rs
#   rust/crates/sts-mgmt-api/src/generated/operations.rs and the two
#     documents /admin-api serves (openapi.{management,console,every}.json)
#   rust/crates/sts-registers/src/generated/schemas.rs and
#     application.schema.json (the application register's whole SCHEMA)
#   docs/v1.2.x/data-model-directory.md
#   docs/v1.2.x/data-model-persistence.md
#
set -euo pipefail

cd "$(dirname "$(realpath "$0")")/../.."

TAG="${STS_NPM_TEST_IMAGE:-iya-sts-npm-test:model-docs}"
tests/tools/corpora-preflight.sh
# shellcheck disable=SC2046
docker build -q $(tests/tools/mirror-contexts.sh) -f tests/Dockerfile \
  -t "${TAG}" . > /dev/null
# The latest documentation version's folder only: a frozen release's pages
# are never regenerated (docs/CLAUDE.md, *The versioned site*).
DOCS_LATEST=docs/v1.2.x
mkdir -p "${DOCS_LATEST}" postgres mariadb \
  rust/crates/sts-store/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/${DOCS_LATEST}:/out/docs" \
  -v "${PWD}/postgres:/out/postgres" \
  -v "${PWD}/mariadb:/out/mariadb" \
  -v "${PWD}/types:/out/types" \
  -v "${PWD}/common:/out/common" \
  -v "${PWD}/rust/crates:/out/rust" \
  -v "${PWD}/rust/crates/sts-store/src/generated:/out/rust-store" \
  "${TAG}" bash -c \
  "node common/model_emit.js --docs && \
   cp docs/v1.2.x/data-model-directory.md \
     docs/v1.2.x/data-model-persistence.md /out/docs/ && \
   cp models/generated/schema.sql /out/postgres/schema.sql && \
   cp models/generated/mariadb.schema.sql /out/mariadb/schema.sql && \
   cp models/generated/domain.d.ts /out/types/domain.generated.d.ts && \
   cp models/generated/api.d.ts /out/types/api.generated.d.ts && \
   cp models/generated/domain_classes.txt /out/common/domain_classes.ts && \
   for crate in \$(ls models/generated/rust); do \
     rm -rf /out/rust/\${crate}/src/generated && \
     cp -r models/generated/rust/\${crate} /out/rust/ && \
     chown -R $(id -u):$(id -g) /out/rust/\${crate} || exit 1; \
   done && \
   cp models/generated/persistence.rs /out/rust-store/ && \
   cp models/generated/schemas.rs \
     /out/rust/sts-registers/src/generated/ && \
   cp models/generated/application.schema.rust.json \
     /out/rust/sts-registers/src/generated/application.schema.json && \
   chown $(id -u):$(id -g) \
     /out/docs/data-model-directory.md \
     /out/docs/data-model-persistence.md \
     /out/postgres/schema.sql \
     /out/mariadb/schema.sql \
     /out/types/domain.generated.d.ts \
     /out/types/api.generated.d.ts \
     /out/common/domain_classes.ts \
     /out/rust-store/persistence.rs \
     /out/rust/sts-registers/src/generated/schemas.rs \
     /out/rust/sts-registers/src/generated/application.schema.json"
# sts-mgmt-api's copy (#444, phase 4): the operation enum it routes by and the
# two documents /admin-api serves and validates against, as the image's model
# build wrote them — and /account-api's (phase 5), which it serves too.
mkdir -p rust/crates/sts-mgmt-api/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-mgmt-api/src/generated:/out/mgmt" \
  "${TAG}" bash -c \
  "cp models/generated/mgmt_operations.rs /out/mgmt/operations.rs && \
   cp models/generated/openapi.management.json \
     models/generated/openapi.console.json \
     models/generated/openapi.every.json \
     models/generated/openapi.account.json /out/mgmt/ && \
   chown $(id -u):$(id -g) /out/mgmt/operations.rs \
     /out/mgmt/openapi.management.json /out/mgmt/openapi.console.json \
     /out/mgmt/openapi.every.json /out/mgmt/openapi.account.json"
# sts-enroll's copy of the enrollment model (#444, phase 6): the very file
# common/enrollment_model.ts reads, which the crate reads whole.
mkdir -p rust/crates/sts-enroll/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-enroll/src/generated:/out/enroll" \
  "${TAG}" bash -c \
  "cp models/generated/enrollment.json /out/enroll/enrollment.json && \
   chown $(id -u):$(id -g) /out/enroll/enrollment.json"
# sts-oauth's copy of the OAuth model (#444, phase 5): the very file
# oauth-oidc/oauth_model.ts reads, which the crate reads whole.
mkdir -p rust/crates/sts-oauth/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-oauth/src/generated:/out/oauth" \
  "${TAG}" bash -c \
  "cp models/generated/oauth.json /out/oauth/oauth.json && \
   chown $(id -u):$(id -g) /out/oauth/oauth.json"
# sts-saml's copy of the SAML model (#444, phase 7): the very file
# saml/saml_model.ts reads, which the crate reads whole.
mkdir -p rust/crates/sts-saml/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-saml/src/generated:/out/saml" \
  "${TAG}" bash -c \
  "cp models/generated/saml.json /out/saml/saml.json && \
   chown $(id -u):$(id -g) /out/saml/saml.json"
# sts-scim's copy (#444, phase 7): the SCIM schemas and the mapping to the
# directory, as scim/scim_map.ts reads them.
mkdir -p rust/crates/sts-scim/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-scim/src/generated:/out/scim" \
  "${TAG}" bash -c \
  "cp models/generated/scim.json /out/scim/scim.json && \
   chown $(id -u):$(id -g) /out/scim/scim.json"
# sts-spiffe's copy of the SPIFFE model (#444, phase 9): the very file
# spiffe/spiffe_model.ts reads, which the crate reads whole.
mkdir -p rust/crates/sts-spiffe/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-spiffe/src/generated:/out/spiffe" \
  "${TAG}" bash -c \
  "cp models/generated/spiffe.json /out/spiffe/spiffe.json && \
   chown $(id -u):$(id -g) /out/spiffe/spiffe.json"
# sts-ws-trust's copy of the SOAP, WS-Trust and WS-Federation model (#444,
# phase 7), and of SAML's beside it: the two files ws-trust/ws_model.ts reads
# as one, because an RSTR carries an assertion held to SAML's own model.
mkdir -p rust/crates/sts-ws-trust/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-ws-trust/src/generated:/out/ws" \
  "${TAG}" bash -c \
  "cp models/generated/ws.json models/generated/saml.json /out/ws/ && \
   chown $(id -u):$(id -g) /out/ws/ws.json /out/ws/saml.json"
# sts-ssf's copy of the Shared Signals model (#444, phase 9): the very file
# ssf/ssf_model.ts reads, which the crate reads whole.
mkdir -p rust/crates/sts-ssf/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-ssf/src/generated:/out/ssf" \
  "${TAG}" bash -c \
  "cp models/generated/ssf.json /out/ssf/ssf.json && \
   chown $(id -u):$(id -g) /out/ssf/ssf.json"
# sts-authn-api's copy (#444, phase 5): the document /authn-api serves and
# holds every answer to, as the image's model build wrote it.
mkdir -p rust/crates/sts-authn-api/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-authn-api/src/generated:/out/authn" \
  "${TAG}" bash -c \
  "cp models/generated/openapi.authn.json /out/authn/ && \
   chown $(id -u):$(id -g) /out/authn/openapi.authn.json"
# sts-report's copy (#444, phase 9): the document /report-api serves, whose
# caps and operators the query grammar is read from.
mkdir -p rust/crates/sts-report/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-report/src/generated:/out/report" \
  "${TAG}" bash -c \
  "cp models/generated/openapi.report.json /out/report/ && \
   chown $(id -u):$(id -g) /out/report/openapi.report.json"
# sts-gnap's copy of the GNAP model (#444, phase 8): the very file
# gnap/gnap_model.ts reads, which the crate reads whole.
mkdir -p rust/crates/sts-gnap/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-gnap/src/generated:/out/gnap" \
  "${TAG}" bash -c \
  "cp models/generated/gnap.json /out/gnap/ && \
   chown $(id -u):$(id -g) /out/gnap/gnap.json"
# sts-authzen's copy of the AuthZEN model (#444): the very file
# authzen/authzen_model.ts reads, which the crate reads whole.
mkdir -p rust/crates/sts-authzen/src/generated
docker run --rm --label com.docker.compose.project=none \
  -v "${PWD}/rust/crates/sts-authzen/src/generated:/out/authzen" \
  "${TAG}" bash -c \
  "cp models/generated/authzen.json /out/authzen/ && \
   chown $(id -u):$(id -g) /out/authzen/authzen.json"
