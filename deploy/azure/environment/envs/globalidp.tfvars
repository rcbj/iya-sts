# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ---------------------------------------------------------------------------
# `globalidp` ON AZURE — THE THREE-REGION CLUSTER (#96): one cell per
# continent, the three jurisdictions #97 chose — zwus2 (westus2, `us`, the
# primary), zgwc (germanywestcentral, Frankfurt, `eu`, the EU 27 and IS, LI
# and NO pinned) and zsea (southeastasia, Singapore, `sg`, SG pinned) —
# behind global-idp.azure.iyasec.io.
#
# The cells are `globalidp.cells.tfvars.json`; the rest is testidpna's.
# ---------------------------------------------------------------------------
# The PUBLIC NAME is in the cells file, which the foundation and the
# global/ stack read too: global-idp.azure.iyasec.io.
acme_email = "tester1@iyasec.io"

extra_environment = {
  # A TEST ENVIRONMENT SENDS ITS AUDIT LOG NOWHERE (#2510, ASVS 5.0.0
  # 16.4.3): product does not start without an audit export destination,
  # and a test deployment is waived, as run-tests.sh waives its stacks.
  AUDIT_EXPORT_ALLOW_NONE = "true"

  STS_DOMAIN                       = "iyasec.io"
  KRB5_REALM                       = "IYASEC.IO"
  KRB5_SERVICE_PRINCIPAL           = "HTTP/global-idp.azure.iyasec.io"
  STS_SPIFFE_TRUST_DOMAIN          = "iyasec.io"
  STS_WORKERS_START_TIMEOUT_MS     = "300000"
  STS_WORKERS_HEAP_LIMIT_MB        = "-1"
  STS_PERSISTENCE_MINTED_RETENTION = "7200000"
  # AWS globalidp's choice (rcbj, 2026-09-30), for this environment's three
  # jurisdictions: a session may be held in any other one. Delete it to test
  # #98 D4's strict default.
  STS_CELL_PERMITTED_TRANSFERS = "us>eu,us>sg,eu>us,eu>sg,sg>us,sg>eu"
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
  Lifecycle = "test-case"
}

# AZURE FRONT DOOR IN FRONT OF THE CELLS (rcbj, 2026-11-13, #1341): one
# profile, the primary cell's; Traffic Manager moves to direct_hostname (in
# the cells file), which is its origin (environment/frontdoor.tf).
cdn_enabled = true
