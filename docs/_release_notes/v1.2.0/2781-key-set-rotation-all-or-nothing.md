---
title: "A refused key rotation leaves a realm's keys as they were"
kind: fixed
issue: 2781
pr: 2952
---

A signing-key rotation moved a trust realm's keys in several steps: the
refresh-token encryption keys first, then the signing keys, one group per
grace period. If a later step was refused, the earlier steps stayed. The
rotation reported a failure even though some keys had already moved. The
credential-signer rotation moved one key family at a time in the same way.

Now every new key is made first and the realm's key set is replaced once.
A rotation refused at any step leaves the realm with the key set it had, on
every node. Two rotations started at the same time move each key once.

An emergency rotation still ends every session of the realm and keeps its
certificates revoked when its new key set is refused. The refusal is
recorded in the audit log.
