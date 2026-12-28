# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ---------------------------------------------------------------------------
# `testidp`: a single-region deployment behind a public name, not a test run.
#
# Applied like any environment (entrypoint.sh passes this file when it exists
# for TF_ENV), with IMAGE_TAG and ALLOWED_CIDR as usual:
#   IMAGE_TAG=<tag> deploy/aws/terraform-local.sh testidp apply
#   deploy/aws/terraform-local.sh testidp destroy
# ALLOWED_CIDR is left unset: the launcher admits THIS host's current public
# address and nothing else, looked up on every build.
# Or from GitHub: .github/workflows/testidp-deploy.yml (allowed_ip is a
# required input — a workflow cannot see its dispatcher's address) and
# testidp-destroy.yml.
#
# What makes it different from `dev` and `ci`, and why:
#   * a public name and certificate — test-idp.iyasec.io, an EXPORTABLE ACM
#     certificate (dns.tf) that the NODES present on their own 8081. The load
#     balancer passes TLS through, as it does for dev and ci, so a client
#     certificate still reaches the service; `cert-init` exports the
#     certificate into the task before the node starts. It terminated at the
#     load balancer for one day and that cost the client certificate —
#     deploy/aws/CLAUDE.md, *TLS passes through the NLB*
#   * (NOT ANY LONGER: its PORTS. The CRL/OCSP listener on 80 and the KDC on
#     TCP 88 were this file's until 2026-09-21, when rcbj asked that every
#     environment publish what this one does — they are the variables'
#     defaults now, so a temporary test environment and this one cannot
#     drift. `variables.tf` carries both arguments.)
#   * product mode with the request dispatcher — the `dispatch` row of
#     tests/tools/modes.sh with STS_MODE=product. THE BOOTSTRAP
#     ADMINISTRATOR'S PASSWORD IS IN SECRETS MANAGER (2026-09-17), at
#     iya-sts/testidp/bootstrap-admin-password, and is printed nowhere; it
#     was a log line in whichever node won the bootstrap claim until then.
#   * larger nodes: 2 vCPU / 8 GiB, with THREE node processes per task
#     (front and two request workers, no surface worker) since 2026-09-29
#     (#340). It was five (three request workers and one surface worker).
#     Every process holds the whole directory and every store, so five idled
#     at 76-87 % of 8 GiB after a few suite runs and a restart was OOM-killed
#     (#339). Two vCPUs gain little from more than 1 + task_cpu / 1024
#     processes. deploy/aws/CLAUDE.md, *Sizing a node*.
#     THE HOSTED-SURFACE WORKER IS BACK, ONE (rcbj, 2026-09-29): #349 makes a
#     request or surface worker hold the directory as a bounded window onto
#     the store rather than all of it, so a fourth process no longer costs a
#     whole copy of the directory. /admin and /portal go to it, so a page an
#     administrator is waiting on no longer queues behind a bulk load on the
#     protocol workers.
#     ONE WORKER THREAD IN A 1 GiB TASK SINCE 2026-09-30 (#364, #366): the
#     request and surface workers are worker THREADS of the front process
#     now, each isolate with a share of one heap budget derived from the
#     task's memory. #366 measured a front and one worker thread under the
#     heavier suite jobs at 684 MB peak in a 1 GiB container; so one request
#     worker, no surface worker, 0.5 vCPU / 1 GiB (Fargate's smallest CPU for
#     1 GiB is 0.25 vCPU; 0.5 because the front and the thread share it).
#     AND THEN NO WORKER AT ALL, THE SAME DAY: with one thread the derived
#     budget is two equal shares of (1024 − 256) MiB, 336 MiB of old space
#     for the front, and the front ran out of heap at 330 MiB restoring
#     testidp's database (STS FATAL "Ineffective mark-compacts near heap
#     limit", exit 139, every node). Alone, the front is one isolate with
#     ~720 MiB in the same 1 GiB; #366 measured a front alone at 558 MB peak.
#   * no suite runner. Backups are deleted with the environment: it is
#     rebuilt many times over the coming weeks, and kept backups would pile up, billed.
# ---------------------------------------------------------------------------
public_hostname  = "test-idp.iyasec.io"
public_zone_name = "iyasec.io"

# CLOUDFRONT IN FRONT OF THE LOAD BALANCER (rcbj, 2026-11-05). A browser reaches
# test-idp.iyasec.io through it; a client certificate, Kerberos, LDAP, SPIFFE
# and the revocation listener use direct_hostname (environment/cloudfront.tf).
cloudfront_enabled    = true
direct_hostname       = "direct.test-idp.iyasec.io"
cloudfront_log_bucket = "iyasec-logs"
cloudfront_log_prefix = "test-idp/"

# THE WAF BLOCKS (rcbj, 2026-11-10). It was in report-only mode for the first
# Qualys scan, whose scanner (139.87.104.123, Qualys US Platform 3) was outside
# the range admitted for it; report-only opened the public name to anyone, and
# a dozen outside sources found it within the hour. For a scan, admit the
# scanner's addresses in ALLOWED_CIDR instead, or set this true for its
# duration only.
waf_report_only = false

# The service's own names under iyasec.io rather than the example domains the
# settings default to (2026-09-18): the default realm's DNS domain (which roots
# the directory at dc=iyasec,dc=io — it was LDAP_BASE_DN until global.domain
# replaced that setting the same day), the Kerberos realm
# (whose lower-cased form is the domain the auto-created service principals and
# the PAC's domain name come from), the acceptor's service principal on the
# public host name, and the SPIFFE trust domain. `dev` and `ci` keep the
# defaults the suite is written against. None of the four can be changed under
# a store that already holds the old names — the directory, the Kerberos keys
# (salted with the realm) and the certificate authority (whose certificates
# name the directory copy of each CRL by DN) were all written under them — so
# the first apply carrying them REPLACED THE DATABASE (deploy/aws/CLAUDE.md).
extra_environment = {
  # A TEST ENVIRONMENT SENDS ITS AUDIT LOG NOWHERE (#2510, ASVS 5.0.0
  # 16.4.3): product does not start without an audit export destination,
  # and a test deployment is waived, as run-tests.sh waives its stacks.
  AUDIT_EXPORT_ALLOW_NONE = "true"

  STS_DOMAIN              = "iyasec.io"
  KRB5_REALM              = "IYASEC.IO"
  KRB5_SERVICE_PRINCIPAL  = "HTTP/test-idp.iyasec.io"
  STS_SPIFFE_TRUST_DOMAIN = "iyasec.io"
  # Room for a request worker to start (#311): every start re-certifies the
  # default realm's signing keys and writes its certificate authority, and on
  # this cluster that passed the 60 s default after a day of suite runs — the
  # pools gave up and every node ran on its front process alone.
  STS_WORKERS_START_TIMEOUT_MS = "300000"
  # THE HEAP BUDGET IS DERIVED (2026-09-30, #366): 0 splits the task's memory
  # between the front and its worker thread, each isolate's young
  # generation inside its share — what #366 measured fitting in 1 GiB. It
  # was -1 (no limit) while the task was 8 GiB (#341).
  STS_WORKERS_HEAP_LIMIT_MB = "0"
  # Minted rows kept two hours past expiry, not the default (rcbj,
  # 2026-09-29): here rather than as a runtime override, which the suite's
  # reset-environment.js clears before every run.
  STS_PERSISTENCE_MINTED_RETENTION = "7200000"
  # THE DIRECTORY AS A WINDOW IN EVERY WORKER (#349): the request and surface
  # workers hold at most ldap.workerCacheEntries people and devices and read
  # the rest from PostgreSQL; the front process still holds all of it. Off
  # (`memory`) by default; this is what lets testidp run the surface worker.
  LDAP_WORKER_DIRECTORY = "postgres-lru"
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

# ONE NODE WITH TWO WORKER THREADS (rcbj, 2026-11-03, #1293): the OpenID
# certification runs go to one deployment, and rcbj asked for a single node
# with two request workers. Three isolates (the front and two threads) is
# within task_cpu / 1024 + 1 at 2 vCPU, and 4 GiB gives each a derived heap
# share well above the 336 MiB the front ran out at in 1 GiB (above).
node_count = 1

sts_mode                = "product"
workers_request_count   = 2
workers_surface_count   = 0
workers_dispatch        = "*"
workers_read_your_write = true

task_cpu    = 2048
task_memory = 4096

delete_automated_backups = true
vpc_cidr                 = "10.52.0.0/16"

tags = {
  ManagedBy = "terraform"
  Stack     = "iya-sts-environment"
  Lifecycle = "long-lived"
}

# MAIL (#311): SES as test-idp.iyasec.io, so that password reset, address
# verification and the emailed sign-in factor can be exercised on a deployed
# product node. The account's SES sandbox still limits recipients to verified
# addresses (deploy/aws/CLAUDE.md, *Mail*).
mail_ses_domain = "test-idp.iyasec.io"

# ONLY iyasec.io RECIPIENTS: the suite's people have invented addresses
# (`@suite.example.test` and the like), and each is sent security notices.
# IAM refuses those before SES counts or delivers them.
mail_allowed_recipients = ["*@iyasec.io"]

# THE SUITE'S CALLBACK TASK SERVES ITS JOBS' CRLs AT ITS PRIVATE DNS NAME
# (#2403, runner/run-in-task.sh's TEST_CRL_HOST), and a product node fetches
# revocation from a private address only for a host it is told about. A test
# environment only: a production install leaves this at its default, none.
revocation_internal_hosts = "vpc"
