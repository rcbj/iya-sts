# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ---------------------------------------------------------------------------
# `testidpna`: `testidp` AS TWO CELLS — North America, issue #98's first
# geography (D5): usw2 (us-west-2, jurisdiction `us`) and cac1 (ca-central-1,
# jurisdiction `ca`), behind the same public name.
#
# WHAT EVERY CELL SETS. The cells themselves — their regions, jurisdictions,
# VPC CIDRs, the countries Route 53 pins to each, and which one holds the
# global database's writer — are `testidpna.cells.tfvars.json`, beside this
# file, which the global/ stack reads too and entrypoint.sh reads to know the
# cells (a JSON file because a shell has jq and no HCL parser). Applied like
# any environment, and the entrypoint does the rest in order:
#   IMAGE_TAG=<tag> deploy/aws/terraform-local.sh testidpna apply
#   deploy/aws/terraform-local.sh testidpna destroy
#
# THE ENVIRONMENT'S NAME IS `testidpna`, NOT `testidp-na`: an environment name
# is 2-12 lower-case letters and digits (it is in every resource name, and a
# cell's names carry the cell as well — `iya-sts-testidpna-cac1-8081`).
#
# **IT CANNOT RUN BESIDE `testidp`.** Both answer to test-idp.iyasec.io, and a
# CNAME (testidp's) cannot share a name with the geolocation records a cell
# writes. Destroy one before applying the other.
#
# Everything else is `testidp.tfvars`'s, for its reasons — read that file.
# ---------------------------------------------------------------------------
public_hostname  = "test-idp.iyasec.io"
public_zone_name = "iyasec.io"

# CLOUDFRONT IN FRONT OF THE CELLS (rcbj, 2026-11-13, #1341): one
# distribution, the primary cell's; the cells' geolocation and latency tree
# moves to direct_hostname, which is the distribution's origin and still the
# name for a client certificate, Kerberos, LDAP, SPIFFE and revocation
# (environment/cloudfront.tf, dns_cells.tf). Written and checked offline only.
cloudfront_enabled = true
direct_hostname    = "direct.test-idp.iyasec.io"

extra_environment = {
  # A TEST ENVIRONMENT SENDS ITS AUDIT LOG NOWHERE (#2510, ASVS 5.0.0
  # 16.4.3): product does not start without an audit export destination,
  # and a test deployment is waived, as run-tests.sh waives its stacks.
  AUDIT_EXPORT_ALLOW_NONE = "true"

  STS_DOMAIN              = "iyasec.io"
  KRB5_REALM              = "IYASEC.IO"
  KRB5_SERVICE_PRINCIPAL  = "HTTP/test-idp.iyasec.io"
  STS_SPIFFE_TRUST_DOMAIN = "iyasec.io"
  # AS ON testidp (#311): room for a worker to start after a day of runs, no
  # V8 heap limit while memory is measured (#341), minted rows kept two hours
  # past expiry (rcbj). NOT testidp's LDAP_WORKER_DIRECTORY=postgres-lru: the
  # directory window requires a single cell (ldap.workerDirectory), so the
  # surface worker stays at 0 here, as each extra process holds the whole
  # directory. NOT its mail either: a cell has no SES identity of its own yet
  # (deploy/aws/CLAUDE.md, *Cells*).
  STS_WORKERS_START_TIMEOUT_MS     = "300000"
  STS_WORKERS_HEAP_LIMIT_MB        = "-1"
  STS_PERSISTENCE_MINTED_RETENTION = "7200000"
  # rcbj, 2026-09-30 (#361): a person's session may be held in the other
  # region, both ways, so each region's own console (Server configuration ->
  # Cells) serves an administrator homed in the other. A realm-level
  # loosening of #98 D4's strict default; the credential-free profile is
  # what is held.
  STS_CELL_PERMITTED_TRANSFERS = "us>ca,ca>us"
  # NO "YOU ARE LEAVING" PAGE (#2518, ASVS 5.0.0 3.7.3): product asks
  # before a protocol redirect leaves, and the protocol jobs and the OpenID
  # conformance runs follow the 302 as a browser would. Here rather than as
  # a runtime override, which reset-environment.js clears before every run.
  STS_SECURITY_PROTOCOL_LEAVING_NOTICE = "false"
  # PRODUCT REQUIRES SENDER-CONSTRAINED TOKENS, PAR AND PUBLIC-KEY
  # CLIENT AUTHENTICATION (#3477). The protocol jobs and the
  # conformance runs use bearer tokens, front-channel codes and
  # client secrets, so these four are off. A deployment leaves them
  # at the product default.
  STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT = "false"
  STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS = "false"
  STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR = "false"
  STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION = "false"
  # AN APPLICATION'S ASSERTION PRIVATE KEY STAYS ON THE ENTRY (#3486).
  # Product no longer stores it. The jobs issue a key and then read it
  # back from the application, so the suite keeps the sealed copy. A
  # deployment leaves the setting off.
  STS_KEYS_RETAIN_APPLICATION_ASSERTION_PRIVATE_KEY = "true"
}

sts_mode                = "product"
workers_request_count   = 2
workers_surface_count   = 0
workers_dispatch        = "*"
workers_read_your_write = true

task_cpu    = 2048
task_memory = 8192

delete_automated_backups = true

tags = {
  ManagedBy = "terraform"
  Stack     = "iya-sts-environment"
  Lifecycle = "long-lived"
}

# THE SUITE'S CALLBACK TASK SERVES ITS JOBS' CRLs AT ITS PRIVATE DNS NAME
# (#2403, runner/run-in-task.sh's TEST_CRL_HOST), and a product node fetches
# revocation from a private address only for a host it is told about. A test
# environment only: a production install leaves this at its default, none.
revocation_internal_hosts = "vpc"
