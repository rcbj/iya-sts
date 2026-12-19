---
title: "In product mode, a RIPEMD-160 XML signature or digest is refused"
kind: security
issue: 2584
pr: 2590
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

In product mode, an XML signature whose SignatureMethod is RSA-RIPEMD160,
RSASSA-PSS RIPEMD160 with MGF1 or ECDSA-RIPEMD160, or whose DigestMethod is
RIPEMD-160, is now refused before any cryptography (`STS-KEYS-0275`). Until
1.2.0 it verified and was only recorded as weak, although RIPEMD-160's 160
bits give the same collision resistance as SHA-1, which product already
refused. This covers every XML path: SAML 2.0 and SAML 1.1 requests and
metadata, federation partners' responses, RFC 7522 assertions, WS-Trust and
WS-Federation. Development mode is unchanged.

**Upgrading.** Nothing to run. A partner that still signs with RIPEMD-160 is
refused in a product realm. Until it moves to SHA-256 or better, name the
method in `saml.acceptedSignatureAlgorithms` (`RSA-RIPEMD160`,
`RSA-PSS-RIPEMD160`, `ECDSA-RIPEMD160`) or the digest in
`saml.acceptedDigestAlgorithms` (`RIPEMD-160`). The signature is then accepted
and recorded as weak, and the log warns once per process
(`STS-KEYS-0276`). A list that names an algorithm also refuses every
algorithm it does not name, so list the ones the realm already uses as well.
See [Cryptography](crypto.md#how-a-list-behaves).
