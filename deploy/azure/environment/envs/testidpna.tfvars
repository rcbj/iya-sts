# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ---------------------------------------------------------------------------
# `testidpna` ON AZURE — THE TWO-REGION CLUSTER (#96): AWS's testidpna in
# Azure's regions — zwus2 (westus2, jurisdiction `us`, the primary) and zcnc
# (canadacentral, `ca`, Canada pinned) — behind na-idp.azure.iyasec.io.
#
# WHAT EVERY CELL SETS. The cells themselves — regions, jurisdictions, VNet
# CIDRs, the countries Traffic Manager pins, which one holds the global
# database's writer, and the environment's public name — are
# `testidpna.cells.tfvars.json`, beside this file,
# which the foundation and the global/ stack read too and entrypoint.sh
# reads to know the cells. Applied like any environment, and the entrypoint
# does the rest in order:
#   IMAGE_TAG=<tag> deploy/azure/terraform-local.sh testidpna apply
#   deploy/azure/terraform-local.sh testidpna destroy
#
# A NAME OF ITS OWN, where AWS's testidpna shares test-idp.iyasec.io with
# testidp and cannot run beside it: here each of the three environments can
# stand at once.
#
# Everything else is `testidp.tfvars`'s, for its reasons, and AWS's
# testidpna.tfvars's where a cell differs (no directory window, no surface
# worker, the permitted transfers).
# ---------------------------------------------------------------------------
# The PUBLIC NAME is in the cells file, which the foundation and the
# global/ stack read too: na-idp.azure.iyasec.io.
acme_email = "tester1@iyasec.io"

extra_environment = {
  # A TEST ENVIRONMENT SENDS ITS AUDIT LOG NOWHERE (#2510, ASVS 5.0.0
  # 16.4.3): product does not start without an audit export destination,
  # and a test deployment is waived, as run-tests.sh waives its stacks.
  AUDIT_EXPORT_ALLOW_NONE = "true"

  STS_DOMAIN                       = "iyasec.io"
  KRB5_REALM                       = "IYASEC.IO"
  KRB5_SERVICE_PRINCIPAL           = "HTTP/na-idp.azure.iyasec.io"
  STS_SPIFFE_TRUST_DOMAIN          = "iyasec.io"
  STS_WORKERS_START_TIMEOUT_MS     = "300000"
  STS_WORKERS_HEAP_LIMIT_MB        = "-1"
  STS_PERSISTENCE_MINTED_RETENTION = "7200000"
  # AWS testidpna's #361 choice (rcbj, 2026-09-30): a person's session may be
  # held in the other region, both ways.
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

vm_size = "Standard_D2s_v5"

tags = {
  ManagedBy = "terraform"
  Stack     = "iya-sts-environment"
  Lifecycle = "long-lived"
}

# AZURE FRONT DOOR IN FRONT OF THE CELLS (rcbj, 2026-11-13, #1341): one
# profile, the primary cell's; Traffic Manager moves to direct_hostname (in
# the cells file), which is its origin (environment/frontdoor.tf).
cdn_enabled = true
