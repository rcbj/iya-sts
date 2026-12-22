# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: openbao/database-password.hcl
#
# ===========================================================================
# WHAT THE DATABASE LOGIN'S ROTATION MAY DO: READ AND UPDATE ONE SECRET (#2412).
#
# ASVS 5.0.0 13.3.4; rcbj, 2026-12-01: "use the service account password
# rotation mechanism for the database password". The service rotates its own
# database login (`common/database_login.ts`): it pushes the new password to
# the password's OWN secret, `secret/sts-database`, FIRST, and changes the
# database's role after. That push needs a write, and `read-only.hcl` is the
# service's identity and stays read-only. So the write is THIS policy, on a
# token of its own, minted by `openbao/seed.js` from the token role
# `sts-database-password` and delivered at start as the secret destination's
# write credential (`persistence.databasePasswordWriteCredential`), sealed on
# that application entry like every other destination's.
#
# **A SECRET OF ITS OWN, AND NOTHING ELSE (the review of #2412).** The
# password used to sit in `secret/sts` beside the KV `kek`, and a KV version
# 2 write replaces the whole map, so a token that could write the password
# could rewrite the key. The seeder's root-token run moves the password to
# `secret/sts-database` and leaves a pointer in `secret/sts`
# (`databasePasswordRef`), which the service follows; this token reaches
# `secret/sts` not at all. The secret holds the password, the one it
# replaced (`databasePasswordPrevious`, the crash window's fall back) and
# `databasePasswordRotatedAt`, and a push refuses one holding anything else.
#
# `read` on the data because the push reads the version it replaces under
# check-and-set; `update` is the write; no `create` (the secret must exist —
# the seeder makes it), no `delete`, no `list`, no other path. `read` on the
# metadata is the version the check-and-set names. `openbao/seed.js` proves
# this policy with the token itself (`sys/capabilities-self`) and refuses to
# finish if it reaches anything else, `secret/sts` included.
# ===========================================================================

path "secret/data/sts-database" {
  capabilities = ["read", "update"]
}

path "secret/metadata/sts-database" {
  capabilities = ["read"]
}

# A periodic token renews itself before each push and every hour; the default
# policy grants it too, and naming it here keeps the policy whole on its own.
path "auth/token/renew-self" {
  capabilities = ["update"]
}
