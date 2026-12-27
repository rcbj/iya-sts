# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ---------------------------------------------------------------------------
# testidpmc's AWS CELLS (#97): what every AWS cell shares — testidpna's
# settings (deploy/aws/environment/envs/testidpna.tfvars argues each). The
# GCP cells' twin is testidpmc.gcp.tfvars; the cells themselves are
# testidpmc.cells.tfvars.json, which every stack of the environment reads.
#
# THE SAME PUBLIC NAME AS testidpna, so the two cannot run together; the
# multi-cloud launcher refuses while testidpna's state exists.
#
# NO STS_CELL_PERMITTED_TRANSFERS: each jurisdiction has a cell in each cloud,
# so a session held away from home inside its jurisdiction is no transfer; one
# ACROSS jurisdictions (us, eu, sg) is refused by the strict default until
# somebody decides otherwise.
# ---------------------------------------------------------------------------
public_hostname  = "test-idp.iyasec.io"
public_zone_name = "iyasec.io"

# ONE CLOUDFRONT DISTRIBUTION IN FRONT OF ALL SIX CELLS (#1341), the primary
# cell's; its origin is the interconnect's tree at direct_hostname, which is
# in the cells file (deploy/aws/environment/cloudfront.tf).
cloudfront_enabled = true

extra_environment = {
  # A TEST ENVIRONMENT SENDS ITS AUDIT LOG NOWHERE (#2510, ASVS 5.0.0
  # 16.4.3): product does not start without an audit export destination,
  # and a test deployment is waived, as run-tests.sh waives its stacks.
  AUDIT_EXPORT_ALLOW_NONE = "true"

  STS_DOMAIN                       = "iyasec.io"
  KRB5_REALM                       = "IYASEC.IO"
  KRB5_SERVICE_PRINCIPAL           = "HTTP/test-idp.iyasec.io"
  STS_SPIFFE_TRUST_DOMAIN          = "iyasec.io"
  STS_WORKERS_START_TIMEOUT_MS     = "300000"
  STS_WORKERS_HEAP_LIMIT_MB        = "-1"
  STS_PERSISTENCE_MINTED_RETENTION = "7200000"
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

# THE KEY-ENCRYPTION KEY IS THE SECRET, NOT THE KMS KEY (#391). The AWS
# stack's default is foundation's multi-region KMS key, but every cell must
# name the SAME KEK, and the GCP cells read it from Secret Manager (copied by
# gcp-global from AWS's `kek` secret) — a GCP node cannot call AWS KMS
# without AWS credentials. deploy/aws/environment refuses "kms" with a cell
# whose cloud is not aws (kek.tf).
kek_provider = "secret"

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
