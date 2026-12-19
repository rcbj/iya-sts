---
title: "PKINIT agrees a reply key with ML-KEM, and a PIV rekey asks for a post-quantum signature key"
kind: added
issue: 2318
pr: 2319
---

PKINIT may agree the reply key with ML-KEM-512, ML-KEM-768 or ML-KEM-1024,
following the editor's copy of draft-ietf-kitten-pkinit-pqc.
`id-pkinit-KEMKeyData` is `{ id-pkinit 7 }`, and `kemInfo` is EXPLICIT `[2]`.
The reply key is HKDF-SHA-512. Those bytes may move if the RFC does.

The KDC signing key stays `ec-p256` unless `krb5.pkinitKdcKeyAlgorithm` is
`ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`. An ML-KEM exchange under the default
is confidentiality only. An ML-DSA reply uses RFC 9882 and SHA-512. No
shipping client sends this yet, the AuthPack needs TCP, composite KEMs are
refused, and classical Diffie-Hellman is unchanged.

`pivTarget` `rekey` asks for an ML-DSA or SLH-DSA key in a signature slot.
Slot 9d is not asked, because a KEM cannot sign the certificate request. A
card that cannot make the key leaves the activity due. A browser, an
operating-system stack, or PKCS #11 middleware that does not offer the key
is outside this service.
