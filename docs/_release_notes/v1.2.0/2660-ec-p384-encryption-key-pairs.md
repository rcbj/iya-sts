---
title: "EC P-384 encryption key pairs, for CNSA"
kind: added
issue: 2660
pr: 2661
---

An application's WS-Trust decryption key pair and a federation
relationship's encryption key may now be issued on EC P-384 (`ec-p384`),
beside `rsa-3072` and `ec-p256`: the classical key agreement CNSA 1.0
recommends, to go with ECDSA P-384 signatures. Choose it under **Issue a key
pair** on an application's **Credentials** tab
(`POST /admin-api/applications/issue-wstrust-decryption-key`,
`"keyAlg":"ec-p384"`), or set a relationship's `fedEncryptionKeyType` to
`ec-p384`. The certificate carries `keyAgreement` alone, as every EC
encryption key does, and a request or assertion is encrypted to it with
XML Encryption 1.1's ECDH-ES, or an ID Token with JWE's `ECDH-ES` and its
key-wrapping forms, on P-384. A federation relationship whose key type
changes between `ec-p256` and `ec-p384` keeps decrypting with the replaced
key through `federation.encryptionKeyGraceS`. Every default is unchanged.
See [Configuring WS-Trust](configure-ws-trust.md#an-applications-own-decryption-key-pair)
and [Configuring federation](configure-federation.md).
