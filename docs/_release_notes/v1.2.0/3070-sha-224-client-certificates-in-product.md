---
title: "In product mode, a TLS client certificate chain signed over SHA-224 or SHA3-224 is not trusted"
kind: security
issue: 3070
pr: 3078
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it, and the XML half (#3037) is not on 1.1.x either"
---

In product mode, a TLS client certificate chain in which the leaf or any
certificate above it, other than the anchor, is signed over SHA-224 or
SHA3-224 is now treated as unverified (`STS-TLS-0104`). This covers RSA
PKCS#1 v1.5, RSASSA-PSS, ECDSA and DSA signatures. A 224-bit hash gives 112
bits of collision resistance, and a signature needs a hash of at least 256
bits (ASVS 5.0.0 11.4.3).

Until 1.2.0, OpenSSL judged the chain at the handshake at its default
security level, which allows 112 bits, so such a chain verified. It could
sign a person in at `/tls/sign-in`, authenticate an RFC 8705 client, a
remote PEP or a SCIM caller, and bind LDAPS with SASL EXTERNAL. The chain is
now checked after the handshake on the main port, every custom listener,
LDAPS and the debugger listener. A session that resumes a demoted handshake
is unverified too (`STS-TLS-0058`). The connection stays open, and the
certificate can still bind an RFC 8705 token, as any unverified certificate
can. The SPIRE Server API and the Broker API refuse such an X509-SVID
(`STS-SPIFFE-0160`). A certificate forwarded by a trusted proxy under RFC
9440 is refused for its hash by name. Before this change it was refused only
because the path builder could not verify SHA-224. Outbound TLS and each
listener's own handshake are unchanged. Development mode is unchanged.

**Upgrading.** Nothing to run. Before: a client certificate issued with
SHA-224, or under an intermediate CA certificate signed with SHA-224,
authenticates in a product deployment. After: it is treated as unverified,
and whatever relied on it refuses the caller. No setting admits these hashes
in product. Re-issue the certificate, or the intermediate CA certificate,
with SHA-256 or better. See
[TLS](tls.md#client-certificates-signed-over-sha-224).
