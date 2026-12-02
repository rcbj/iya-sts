# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ---------------------------------------------------------------------------
# `ci`: the environment `./run-tests.sh --target=aws-ephemeral` and
# .github/workflows/aws-cluster.yml apply, test and destroy. Every other
# variable is the environment's own default; entrypoint.sh passes this file
# when it exists for TF_ENV.
# ---------------------------------------------------------------------------

# THE SUITE'S CALLBACK TASK SERVES ITS JOBS' CRLs AT ITS PRIVATE DNS NAME
# (#2403, runner/run-in-task.sh's TEST_CRL_HOST), and a product node fetches
# revocation from a private address only for a host it is told about. A test
# environment only: a production install leaves this at its default, none.
revocation_internal_hosts = "vpc"
