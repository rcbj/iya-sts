---
title: "Composite ML-DSA signatures are verified and pre-hashed by OpenSSL"
kind: security
issue: 3042
pr: 3050
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

Verifying the ECDSA or EdDSA half of a composite ML-DSA signature, and the
SHA-2 or SHAKE256 pre-hash of the signed message, ran in the `@noble/curves`
and `@noble/hashes` JavaScript libraries. Both now run on node's OpenSSL, as
signing and key generation already did, in JOSE, COSE, X.509, CMS, XML and
OpenPGP (ASVS 5.0.0 11.2.1). Signatures, keys and algorithm identifiers are
the same bytes, and `@noble/curves` is no longer a dependency of the service.
One verdict is stricter: an EdDSA half whose signature or public key is not
canonically encoded is refused, as RFC 8032 requires; the library accepted
it. See [Security in product mode](product-security.md#algorithms).

**Upgrading.** Nothing to run.
