# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ---------------------------------------------------------------------------
# `globalidp`: THE SIX-REGION TEST CASE (#367, rcbj 2026-09-30) — iya-sts as
# six cells on three continents behind global-idp.iyasec.io:
#
#   usw2  us-west-2       us   the PRIMARY: the global database's writer
#   use2  us-east-2       us
#   euc1  eu-central-1    eu   Frankfurt   } the EU and EEA countries are
#   euw1  eu-west-1       eu   Ireland     } pinned to these two, by latency
#   apse1 ap-southeast-1  sg   Singapore     Singapore pinned
#   apse5 ap-southeast-5  my   Malaysia      Malaysia pinned (there is no
#                                            AWS region in the Philippines)
#
# The cells, their CIDRs and the pinned countries are
# `globalidp.cells.tfvars.json`, beside this file. Applied like any
# multi-cell environment, and the entrypoint does the order:
#   IMAGE_TAG=<tag> deploy/aws/terraform-local.sh globalidp apply
#   deploy/aws/terraform-local.sh globalidp destroy
#
# BEFORE THE FIRST APPLY an administrator enables ap-southeast-5 on the
# account (an opt-in region) and re-applies foundation/ with its default
# `permitted_regions` and `public_dns`, which name every region and the name
# here (deploy/aws/CLAUDE.md, *globalidp*).
#
# A NAME OF ITS OWN, so it stands beside testidp or testidpna rather than
# taking test-idp.iyasec.io in turn; each cell's console is
# `<cell>.global-idp.iyasec.io`.
#
# Everything else is testidpna's, for its reasons — read that file.
# ---------------------------------------------------------------------------
public_hostname  = "global-idp.iyasec.io"
public_zone_name = "iyasec.io"

# CLOUDFRONT IN FRONT OF THE CELLS (#1341): testidpna's arrangement.
cloudfront_enabled = true
direct_hostname    = "direct.global-idp.iyasec.io"

extra_environment = {
  # A TEST ENVIRONMENT SENDS ITS AUDIT LOG NOWHERE (#2510, ASVS 5.0.0
  # 16.4.3): product does not start without an audit export destination,
  # and a test deployment is waived, as run-tests.sh waives its stacks.
  AUDIT_EXPORT_ALLOW_NONE = "true"

  STS_DOMAIN              = "iyasec.io"
  KRB5_REALM              = "IYASEC.IO"
  KRB5_SERVICE_PRINCIPAL  = "HTTP/global-idp.iyasec.io"
  STS_SPIFFE_TRUST_DOMAIN = "iyasec.io"
  # AS ON testidpna: room for a worker to start, no V8 heap limit while
  # memory is measured (#341), minted rows kept two hours past expiry; no
  # directory window (it requires a single cell) and no mail (a cell has no
  # SES identity of its own yet).
  STS_WORKERS_START_TIMEOUT_MS     = "300000"
  STS_WORKERS_HEAP_LIMIT_MB        = "-1"
  STS_PERSISTENCE_MINTED_RETENTION = "7200000"
  # testidpna's #361 choice (rcbj, 2026-09-30), carried to every pair of
  # this environment's four jurisdictions: a person's session may be held in
  # any other jurisdiction, so each region's own console (Server
  # configuration -> Cells) serves an administrator homed elsewhere. A
  # realm-level loosening of #98 D4's strict default, the credential-free
  # profile being what is held; delete this line to test the strict default.
  # Two cells of ONE jurisdiction need no entry: staying in a jurisdiction
  # is always allowed.
  STS_CELL_PERMITTED_TRANSFERS = "us>eu,us>sg,us>my,eu>us,eu>sg,eu>my,sg>us,sg>eu,sg>my,my>us,my>eu,my>sg"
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
  Lifecycle = "test-case"
}
