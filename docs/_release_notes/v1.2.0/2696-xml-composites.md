---
title: "Composite ML-DSA and composite ML-KEM on every XML surface"
kind: added
issue: 2696
pr: 2703
---
WS-Trust, SAML 2.0, SAML 1.1 and WS-Federation can now sign XML with
ML-DSA-65-ES384 or ML-DSA-87-ES384 (RFC 10073 composites of ML-DSA and ECDSA
P-384). They can also encrypt to a certificate holding a composite ML-KEM
key, and decrypt with one: MLKEM768-X25519, MLKEM768-ECDH-P256 or
MLKEM1024-ECDH-P384 (draft-ietf-lamps-pq-composite-kem-24).

All five are **off by default**. Each XML surface enables them separately,
with `wstrust.xmlComposites`, `saml2.xmlComposites`, `saml11.xmlComposites`
or `wsfed.xmlComposites`. Each surface can also choose its own signature
algorithm with `<surface>.signatureAlgorithm`; when that is empty, the
surface uses `saml.signatureAlgorithm`, as before.

An application's WS-Trust decryption key can now be a composite ML-KEM, and
a message-signing certificate can be a composite ML-DSA.

**The XML identifiers are provisional.** They belong to this service and are
not yet in any standard, so they will change when a standard names them:

- `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384`
- `#ml-dsa-87-es384`
- `#ml-kem-768-x25519`
- `#ml-kem-768-p256`
- `#ml-kem-1024-p384`

See [WS-Trust → Composite algorithms](ws-trust.md#composite-hybrid-algorithms)
and [Post-quantum encryption → Composite ML-KEM](post-quantum-encryption.md#composite-ml-kem-provisional-identifiers).
