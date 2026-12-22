---
title: "The deployments let the service rotate its key-encryption key"
kind: changed
issue: 2342
pr: 2347
---
The AWS, GCP and Azure Terraform in this repository, and the Docker Compose
stack's OpenBao policy, now let the service rotate its key-encryption key as
well as use it, on that one key and nothing wider. The daily `keys.kek-age`
job and **Rotate the key-encryption key** were refused there before, and the
job logged `STS-KEYS-0219` every day once the key was due.

* **AWS**: `kms:RotateKeyOnDemand` and `kms:ListKeyRotations` on the key's
  primary.
* **GCP**: a custom role of `cloudkms.cryptoKeyVersions.create` and
  `cloudkms.cryptoKeys.update`, bound on the key.
* **Azure**: a custom role of `Microsoft.KeyVault/vaults/keys/rotate/action`,
  assigned on the key.
* **OpenBao**: `update` on `transit/keys/sts-kek/rotate`. The key's
  configuration stays refused.

**Any rotation now restarts the job's clock.** Before it rotates, the job
asks the key service when the key's current material was made, and a
rotation by another node or cell, by the key service's own schedule or by an
operator restarts the clock instead of being followed by a second rotation.
On AWS a node in a multi-region replica's region rotates, and asks, through
the primary key in the primary's region, so every cell of a multi-region
deployment can rotate and none logs `STS-KEYS-0219` after another has.
A rotation still under way (AWS's `GetKeyRotationStatus`, or a
`ConflictException`) also restarts the clock. A key the key service rotates
on its own schedule, no less often than `keys.kekMaxAgeDays`, is left to it.
This is the default on AWS, GCP and Azure here, where each rotates yearly.
Each cell's due date is spread by up to 72 hours.

**On AWS, re-apply the foundation, then every environment.** Until both are
applied, the job logs `STS-KEYS-0221` and `STS-KEYS-0219` every day.

Each Terraform grant is `kek_rotation_grant`, on by default; an administrator
re-applies the foundation to receive it. An OpenBao store seeded before this
release keeps its old policy until the seeder runs once with a root token in
`STS_BAO_TOKEN`. See
[Encryption at rest](encryption-at-rest.md#rotating-the-key-encryption-key).
