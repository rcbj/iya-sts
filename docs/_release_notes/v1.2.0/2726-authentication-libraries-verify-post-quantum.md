---
title: "The Iya authentication libraries verify the post-quantum algorithms"
kind: changed
issue: 2726
pr: 2727
---
The documentation no longer says that most client libraries cannot verify
ML-DSA. Every Iya authentication library verifies the post-quantum
signature algorithms this service publishes for its protocol, and accepts
an `AKP` key. The list, and what each library signs or decrypts, is on
[Authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms).

A relying party outside that set may still reject ML-DSA or an `AKP` key.
Access tokens stay ES384 and ID Tokens stay RS256 until a client asks
otherwise. `keys.offerKemEncryption` and `keys.encryptionKemAlgs` stay off
by default. Ed448 DPoP ([#2708](https://github.com/rcbj/iya-sts/issues/2708))
and post-quantum GNAP key proofs
([#2709](https://github.com/rcbj/iya-sts/issues/2709)) are unchanged.
