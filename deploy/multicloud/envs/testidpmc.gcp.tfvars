# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ---------------------------------------------------------------------------
# testidpmc's GCP CELLS (#97): the AWS cells' settings (testidpmc.aws.tfvars),
# in GCP's variables — the must-agree settings (mode, public base URL, the
# names) are the same, or the cluster refuses the node.
#
# The certificate is ACME's for the shared name and the cell's console name,
# through the challenge delegation deploy/multicloud/interconnect writes.
# ---------------------------------------------------------------------------
public_hostname = "test-idp.iyasec.io"
dns_zone_name   = "gcp.iyasec.io"
acme_email      = "tester1@iyasec.io"

# BEHIND THE AWS PRIMARY CELL'S CLOUDFRONT DISTRIBUTION (#1341): the cells
# believe its edges and require its origin secret; direct_hostname is in the
# cells file (deploy/gcp/environment/cdn.tf).
cdn_enabled = true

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

# THE KEY-ENCRYPTION KEY STAYS THE GLOBAL SECRET (#391). deploy/gcp's
# default is its Cloud KMS key, which an AWS cell cannot use; and every cell
# must name the SAME KEK, because the service stores the KEK's name in every
# wrapped data key and refuses a row whose name differs. So a GCP cell reads
# the global `kek` deploy/multicloud/gcp-global copied from AWS, as an AWS
# cell reads the original. deploy/gcp/environment/kek.tf refuses `kms` in a
# cell; this says it rather than relying on the refusal.
kek_provider = "secret"

sts_mode                = "product"
workers_request_count   = 2
workers_surface_count   = 0
workers_dispatch        = "*"
workers_read_your_write = true

machine_type = "e2-standard-2"

labels = {
  managed-by = "terraform"
  stack      = "iya-sts-environment"
  lifecycle  = "long-lived"
}
