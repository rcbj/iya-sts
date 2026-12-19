---
title: "Every algorithm list in the console is chosen, never typed"
kind: changed
issue: 2527
pr: 2528
---

The console no longer asks anybody to type an algorithm identifier. A
realm's token signing algorithms (`keys.signingAlgorithms`),
`federation.jwtAlgorithms`, `tls.certificateAlgorithms`,
`tls.signatureAlgorithms`, `keys.encryptionKemAlgs` and
`oid4vp.responseEncryptionKeyAlgs` are drawn as the passkey algorithms
already were: a box per algorithm and a number for its place, 1 first.
On **Directory → Policies**, the passkey policy's registration and
attestation algorithms, its hints and the post-login policy's PIV slots
are drawn the same way. The stored values and the management API are
unchanged.
