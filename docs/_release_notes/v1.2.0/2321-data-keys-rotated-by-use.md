---
title: "A data encryption key is rotated before its encryptions reach the AES-GCM bound"
kind: security
issue: 2321
pr: 2348
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
Every encryption under a stored AES-256-GCM data encryption key is now
counted, across every process and every node, and the key is rotated before
the bound NIST SP 800-38D sets for random 96-bit IVs (ASVS 5.0.0 11.3.4).
Until now a data key was rotated only by age (`keys.dataKeyRotationDays`).

* `keys.dataKeyMaxEncryptions` (2^31 by default, at most 2^32 less 2^24) is the most
  encryptions one key may make. Each process reserves blocks of
  `keys.dataKeyEncryptionBlock` (16384) encryptions in the key's row of the
  key table, under the row's lock, and seals only inside the blocks it holds.
* At three quarters of the bound, the new scheduler job
  `keys.data-key-usage-rotate` gives the key a successor, the same rotation
  as the yearly one. It also runs every hour.
* Past what a process has reserved, a seal is refused (`STS-KEYS-0245`) rather
  than made, including when the store cannot be reached; minted rows wait for
  the next write and a directory write is retried.
* **Monitoring → Encryption** shows each key's encryptions and bound, and
  `GET /admin-api/encryption` answers them as `dataKeys.keys[].encryptions`
  and `maxEncryptions`.

A key made before this release starts its count at zero. No schema change.
See [Encryptions per data key](encryption-at-rest.md#encryptions-per-data-key).
