---
title: "Composite keys in a hardware security module"
kind: added
issue: 2637
pr: 2644
---

With `keys.pkcs11CompositeKeys` on (off by default, settable per realm), a
realm's ML-DSA-87-ES384 and ML-DSA-65-ES384 keys, and a composite CA key of
those algorithms, are held in the HSM as two token keys, an ML-DSA key and an
EC P-384 key, under one stored reference. Each half signs in the token and
iya-sts assembles the composite signature; neither private half leaves it. A
rotation replaces both halves together. A missing half is refused with
`STS-KEYS-0292`, halves that are not a pair with `STS-KEYS-0293`. The ML-DSA
half must sign with the composite's context string, which the shipped
PKCS#11 binding cannot pass and SoftHSM2 2.6 cannot sign. Until a module and
binding can, the composites are made in software and `STS-KEYS-0291` is
logged. See [Keys in a hardware security module](hsm.md).
