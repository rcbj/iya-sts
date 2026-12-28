# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ---------------------------------------------------------------------------
# testidp ON GCP (issue #95): what differs from the test environments, as
# deploy/aws/environment/envs/testidp.tfvars — the same product mode, workers,
# node size and iyasec.io names, under the GCP sub-domain.
#
# **ITS PUBLIC NAME IS test-idp.gcp.iyasec.io, NOT test-idp.iyasec.io.** AWS
# answers test-idp.iyasec.io and manages iyasec.io; this environment's name
# is in the zone Route 53 delegates to Cloud DNS. One name for both clouds is
# #97's question.
#
# The foundation must list `testidp` with this public_hostname: that is
# what made the certificate's secret and let node-a answer the challenge.
# ---------------------------------------------------------------------------
public_hostname = "test-idp.gcp.iyasec.io"

# CLOUD CDN IN FRONT OF THE LOAD BALANCER (rcbj, 2026-11-13, #1341): a browser
# reaches test-idp.gcp.iyasec.io through a global external Application Load
# Balancer; a client certificate, Kerberos, LDAP, SPIFFE and the revocation
# listener use direct_hostname, the passthrough load balancer (cdn.tf).
cdn_enabled     = true
direct_hostname = "direct.test-idp.gcp.iyasec.io"

# The ACME account's contact (expiry notices): an address at iyasec.io, the
# one mail is delivered to for this project.
acme_email = "tester1@iyasec.io"

extra_environment = {
  # A TEST ENVIRONMENT SENDS ITS AUDIT LOG NOWHERE (#2510, ASVS 5.0.0
  # 16.4.3): product does not start without an audit export destination,
  # and a test deployment is waived, as run-tests.sh waives its stacks.
  AUDIT_EXPORT_ALLOW_NONE = "true"

  STS_DOMAIN                       = "iyasec.io"
  KRB5_REALM                       = "IYASEC.IO"
  KRB5_SERVICE_PRINCIPAL           = "HTTP/test-idp.gcp.iyasec.io"
  STS_SPIFFE_TRUST_DOMAIN          = "iyasec.io"
  STS_WORKERS_START_TIMEOUT_MS     = "300000"
  STS_WORKERS_HEAP_LIMIT_MB        = "-1"
  STS_PERSISTENCE_MINTED_RETENTION = "7200000"
  LDAP_WORKER_DIRECTORY            = "postgres-lru"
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

# ONE NODE WITH TWO REQUEST WORKERS AND NO SURFACE WORKER, as AWS's
# testidp runs since 2026-11-03 (#1293) and was rebuilt on 2026-11-10 (rcbj:
# "a single cluster node configuration").
node_count = 1

sts_mode                = "product"
workers_request_count   = 2
workers_surface_count   = 0
workers_dispatch        = "*"
workers_read_your_write = true

# 2 vCPU / 8 GB, AWS's 2048 / 8192.
machine_type = "e2-standard-2"

vpc_cidr = "10.52.0.0/16"

labels = {
  managed-by = "terraform"
  stack      = "iya-sts-environment"
  lifecycle  = "long-lived"
}
