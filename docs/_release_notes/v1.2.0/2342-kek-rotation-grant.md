---
title: "The deployments let the service rotate its key-encryption key"
kind: changed
issue: 2342
---
The AWS, GCP and Azure Terraform in this repository, and the Docker Compose
stack's OpenBao policy, now let the service rotate its key-encryption key as
well as use it, on that one key and nothing wider. The daily `keys.kek-age`
job and **Rotate the key-encryption key** were refused there before, and the
job logged `STS-KEYS-0219` every day once the key was due.

* **AWS**: `kms:RotateKeyOnDemand` on the key's primary.
* **GCP**: a custom role of `cloudkms.cryptoKeyVersions.create` and
  `cloudkms.cryptoKeys.update`, bound on the key.
* **Azure**: a custom role of `Microsoft.KeyVault/vaults/keys/rotate/action`,
  assigned on the key.
* **OpenBao**: `update` on `transit/keys/sts-kek/rotate`. The key's
  configuration stays refused.

Each Terraform grant is `kek_rotation_grant`, on by default; an administrator
re-applies the foundation to receive it. An OpenBao store seeded before this
release keeps its old policy until the seeder runs once with a root token in
`STS_BAO_TOKEN`. See
[Encryption at rest](encryption-at-rest.md#rotating-the-key-encryption-key).
