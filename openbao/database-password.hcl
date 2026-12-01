# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: openbao/database-password.hcl
#
# ===========================================================================
# WHAT THE DATABASE LOGIN'S ROTATION MAY DO: READ AND UPDATE ONE PATH (#2412).
#
# ASVS 5.0.0 13.3.4; rcbj, 2026-12-01: "use the service account password
# rotation mechanism for the database password". The service rotates its own
# database login (`common/database_login.ts`): it pushes the new password to
# `secret/sts` — the path it reads the password from — FIRST, and changes the
# database's role after. That push needs a write, and `read-only.hcl` is the
# service's identity and stays read-only. So the write is THIS policy, on a
# token of its own, minted by `openbao/seed.js` from the token role
# `sts-database-password` and delivered at start as the secret destination's
# write credential (`persistence.databasePasswordWriteCredential`), sealed on
# that application entry like every other destination's.
#
# `read` on `secret/data/sts` because a KV version 2 write replaces the whole
# map: the push reads the version there and writes it back with the one
# field replaced (`databasePassword`, and `databasePasswordRotatedAt`), so the
# KV `kek` beside it is kept. `update` is the write; no `create` (the secret
# must exist — a push never creates one), no `delete`, no `list`, no other
# path. `read` on the metadata is the version the check-and-set names.
#
# **WHAT THIS WIDENS, STATED**: the holder of this token can write the whole
# map at `secret/sts`, the KV `kek` member included. In the compose stack the
# key-encryption key in use is the Transit key `sts-kek`, which this policy
# does not reach; the KV `kek` is what `keys.kekProvider=vault` stacks and a
# stack moving to Transit (`keys.previousKek*`) read. The token is held by the
# running service, which already holds the database password's value.
# `openbao/seed.js` proves this policy with the token itself
# (`sys/capabilities-self`) and refuses to finish if it reaches anything
# else.
# ===========================================================================

path "secret/data/sts" {
  capabilities = ["read", "update"]
}

path "secret/metadata/sts" {
  capabilities = ["read"]
}

# A periodic token renews itself before each push; the default policy grants
# it too, and naming it here keeps the policy whole on its own.
path "auth/token/renew-self" {
  capabilities = ["update"]
}
