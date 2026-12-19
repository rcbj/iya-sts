---
title: "In product mode, a SHA-224 or SHA3-224 XML signature or digest is refused"
kind: security
issue: 3037
pr: 3049
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

In product mode, an XML signature whose SignatureMethod is RSA-SHA224,
RSASSA-PSS SHA224 or SHA3-224 with MGF1, ECDSA-SHA224 or ECDSA-SHA3-224, or
whose DigestMethod is SHA-224 or SHA3-224, is now refused before any
cryptography (`STS-KEYS-0275`). A 224-bit hash gives 112 bits of collision
resistance, and a signature needs a hash of at least 256 bits (ASVS 5.0.0
11.4.3). Until 1.2.0 these verified and were not even recorded as weak, and
the SAML metadata advertised them in its algorithm-support extension. The
same rule RIPEMD-160 follows now covers them, on every XML path: SAML 2.0
and SAML 1.1 requests and metadata, federation partners' responses, RFC 7522
assertions, WS-Trust and WS-Federation. The metadata no longer advertises
them in either mode. Development mode still accepts them, now recorded as
weak. No other surface changes, because only XML has a SHA-224 algorithm.

**Upgrading.** Nothing to run. Before: a partner that signs with SHA-224 is
accepted in a product realm. After: it is refused (`STS-KEYS-0275`), and the
sign-in or request fails. Until the partner moves to SHA-256 or better, name
its method in `saml.acceptedSignatureAlgorithms` (`RSA-SHA224`,
`RSA-PSS-SHA224`, `RSA-PSS-SHA3-224`, `ECDSA-SHA224`, `ECDSA-SHA3-224`) or its
digest in `saml.acceptedDigestAlgorithms` (`SHA-224`, `SHA3-224`). The
signature is then accepted and recorded as weak, and the log warns once per
process (`STS-KEYS-0276`). A list that names an algorithm also refuses every
algorithm it does not name, so list the ones the realm already uses as well.
See [Cryptography](crypto.md#how-a-list-behaves).
