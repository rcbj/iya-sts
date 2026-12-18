---
title: "ML-KEM JOSE key derivation uses OpenSSL KMAC256"
kind: security
issue: 2459
pr: 2460
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
The KMAC256 step that derives a content-encryption key from an ML-KEM
shared secret (draft-ietf-jose-pqc-kem-05) now runs in node's OpenSSL,
through `crypto.createMac`. The derivation is unchanged, so a ciphertext
issued before the upgrade still decrypts. TurboSHAKE, which HPKE uses for
two of its key-derivation functions, stays in `@noble/hashes`: OpenSSL 3.5
has no TurboSHAKE. See
[Post-quantum key establishment](post-quantum-encryption.md#the-algorithms).

**Upgrading.** Nothing to run.
