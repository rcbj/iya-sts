# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: openbao/read-only.hcl
#
# ===========================================================================
# WHAT THE IDENTITY SERVICE MAY DO IN THE SECRET STORE: READ TWO VALUES.
#
# The client certificate `openbao/seed.js` issues is mapped to this policy and
# to nothing else, so the whole of what this service can do with the store is
# below — and every capability it does NOT list is denied, because Vault and
# OpenBao deny by default.
#
# **IT CANNOT WRITE ITS OWN SECRETS**, which is the property worth having and
# the one a test asserts: a compromised identity service cannot rotate the
# key-encryption key out from under the data it sealed, cannot change the
# database password, and cannot plant a key of its own. What it can do is read
# the two values it was given at startup — which is all `common/secrets.js`
# ever asks for.
#
# `secret/data/sts` is the kv-v2 READ path and `secret/metadata/sts` is what a
# client needs to see the version; neither `create` nor `update` nor `delete`
# nor `list` appears on either.
#
# **AND THE USE OF ONE TRANSIT KEY (#391)**: `transit/keys/sts-kek` to read the
# key's type and versions (never its material: it is not exportable), and
# `update` on `transit/encrypt/sts-kek` and `transit/decrypt/sts-kek`, which is
# how Transit spells "use". That is the key-encryption key with
# `keys.kekProvider=vault-transit`: it wraps each data encryption key in the
# store and never leaves it.
#
# **AND ITS ROTATION, `update` on `transit/keys/sts-kek/rotate` (2026-11-30)**,
# so the service's daily `keys.kek-age` job (once the key is
# `keys.kekMaxAgeDays` old) and the console's *Rotate the key-encryption key*
# can rotate it. keystore.rotateKek() makes exactly two calls for
# `vault-transit` (common/secrets.js): `POST transit/keys/sts-kek/rotate`, and
# `GET transit/keys/sts-kek` for the new `latest_version`, which the read
# above already allows. Without it the job logged STS-KEYS-0219 every day once
# the key was due. **Rotation is not the change the paragraph above guards
# against**: a new version is added and every earlier one still decrypts —
# only `…/config` (`min_decryption_version`, `exportable`,
# `deletion_allowed`) can retire a version or let the key out or be deleted.
# So **NOT `transit/keys/sts-kek/config`**, and no `delete` on the key: a
# compromised service can add versions, and cannot change which ones open
# what it sealed. `openbao/seed.js` proves all of it with the certificate.
# ===========================================================================

path "secret/data/sts" {
  capabilities = ["read"]
}

path "secret/metadata/sts" {
  capabilities = ["read"]
}

# THE DATABASE PASSWORD'S OWN SECRET (#2412), where `secret/sts`'s
# `databasePasswordRef` points once the seeder has moved it. Read only: the
# rotation writes it with a token of its own (`database-password.hcl`).
path "secret/data/sts-database" {
  capabilities = ["read"]
}

path "secret/metadata/sts-database" {
  capabilities = ["read"]
}

# The token this service logs in with renews itself rather than logging in
# again on every read; without this it would have to hold a certificate
# handshake open for the life of the process.
path "transit/keys/sts-kek" {
  capabilities = ["read"]
}

path "transit/encrypt/sts-kek" {
  capabilities = ["update"]
}

path "transit/decrypt/sts-kek" {
  capabilities = ["update"]
}

path "transit/keys/sts-kek/rotate" {
  capabilities = ["update"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}
