---
title: "Every composite ML-DSA algorithm, for JOSE and X.509"
kind: changed
issue: 2545
pr: 2549
---

**JOSE composites follow draft-ietf-jose-pq-composite-sigs-07**, and the
realm publishes a twelfth post-quantum key, **`ML-DSA-65-ES384`**, which -07
added. A composite key made since this release writes its ECDSA half as -07
and RFC 10073 do: the public key is `0x04 || x || y`, the private key an
ECPrivateKey, and the signature a DER `Ecdsa-Sig-Value`. Such a JWS
signature is the X.509 composite signature of the same key, byte for byte.

**Nothing already published changes.** A composite key made before this
release, kept in a realm or a signer group, goes on signing in -03's raw
form (`x || y`, `r || s`) under the `pub` and `kid` it was published with,
until it rotates. Verification accepts either form of public key and of
signature, so a client's -03 DPoP proof, client assertion or request object
still verifies. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448`, which -07 dropped,
are still signed and accepted as -03 defined them.

**X.509 has all eighteen composites of RFC 10073**, including the two
brainpool ones, `mldsa65-ecdsa-brainpoolp256r1-sha512` (1.3.6.1.5.5.7.6.47)
and `mldsa87-ecdsa-brainpoolp384r1-sha512` (1.3.6.1.5.5.7.6.50), for
`pki.signatureAlgorithm`, the Certificate Workbench and certificate
verification. The composite algorithms are cited to RFC 10073, which
published draft-ietf-lamps-pq-composite-sigs-19 unchanged.

XML Signature has no composite ML-DSA identifier in any standard or draft,
and HashML-DSA may not be used in X.509 (RFC 9881 section 8.3), so neither is
offered. COSE gained ML-DSA-87-ES384 and ML-DSA-65-ES384 later in 1.2.0, under
the provisional identifiers -57 and -56 that draft-ietf-jose-pq-composite-sigs-07
requests (#2630 for passkeys, #2635 for `vc+cose`).
