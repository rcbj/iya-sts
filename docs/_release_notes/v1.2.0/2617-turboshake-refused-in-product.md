---
title: "In product mode, the TurboSHAKE HPKE key derivations are refused"
kind: security
issue: 2617
pr: 2620
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

In product mode, iya-sts now refuses the HPKE key derivation functions
TurboSHAKE128 and TurboSHAKE256 (KDF ids `0x0012` and `0x0013`) before any
secret reaches them (`STS-KEYS-0281`). They run in JavaScript because OpenSSL
3.5 has no TurboSHAKE, and ASVS 5.0.0 11.2.1 asks for cryptography on
industry-validated implementations. Development mode keeps them, so
draft-ietf-hpke-pq's test vectors can still be checked.

**Upgrading.** Nothing to run, and nothing changes for a working deployment.
No JWE algorithm this service offers uses TurboSHAKE: `HPKE-0` to `HPKE-16`
use HKDF or SHAKE256, which run on OpenSSL. No setting names a KDF.

The Kerberos AES enctypes are unchanged. Their AES runs on OpenSSL, and the
ciphertext stealing, n-fold and string-to-key built on top of it are now
checked against the published vectors of RFC 3961 and RFC 3962. See
[Cryptographic inventory](crypto-inventory.md#what-is-still-computed-in-javascript).
