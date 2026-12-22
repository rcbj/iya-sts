---
title: "The classical half of a composite ML-DSA key is made and signed by OpenSSL"
kind: security
issue: 2321
pr: 2368
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
A composite ML-DSA certificate or key from the PKI workbench (an ML-DSA key
paired with ECDSA P-256, P-384 or P-521, or with Ed25519 or Ed448) had its
classical half generated, derived and signed by a JavaScript curve library
whose arithmetic is not constant time. Node.js's OpenSSL now does all three
(ASVS 5.0.0 11.2.4), as it already did for the RSA half. The keys, the
encodings and the signatures are the same format, so a composite key or
certificate made before this change still signs and verifies. An ECDSA
half whose ECPrivateKey leaves out its curve (the draft requires the
NamedCurve, but another producer may omit it) is still read, with the curve
the composite algorithm names; one naming a different curve from the
algorithm's is now refused where it was silently used. See
[Cryptographic inventory](crypto-inventory.md).

**Upgrading.** Nothing to run.
