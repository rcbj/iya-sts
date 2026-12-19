---
title: "Composite ML-DSA signatures in CMS (RFC 10082)"
kind: added
issue: 2636
pr: 2643
---
A CMS SignedData may now be signed and verified with a hybrid of ML-DSA
and ECDSA P-384, under RFC 10082: `ML-DSA-87-ES384` and `ML-DSA-65-ES384`,
both over SHA-512 with a CMSAlgorithmProtection attribute, and valid only
when both halves verify. The Kerberos KDC signs its PKINIT replies with
one when `krb5.pkinitKdcKeyAlgorithm` is `mldsa87-ecdsa-p384-sha512` or
`mldsa65-ecdsa-p384-sha512` (the default stays `ec-p384`), and accepts a
client's AuthPack signed with one. A passkey attestation evidence record
accepts a timestamp token from a TSA that signs with one. Every composite
signature is refused, in both directions, while `keys.postQuantumSigning`
is off. SCEP and EST are unchanged. See
[Certificate authority](pki.md#a-composite-key-in-a-cms-signature-rfc-10082).
