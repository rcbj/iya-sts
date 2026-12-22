---
title: "Post-quantum WS-Trust and SAML: ML-DSA and ML-KEM end to end"
kind: added
issue: 2601
pr: 2607
---

WS-Trust and SAML 2.0 can now be post-quantum on every leg, with the
identifiers of draft-eastlake-rfc9231bis-xmlsec-uris. A message-signing
certificate may be issued with an ML-DSA-44, -65 or -87 key, and a WS-Trust
request signed with it authenticates its holder. An application's WS-Trust
decryption key may be ML-KEM-512, -768 or -1024, issued or uploaded, and a
request encrypted to it opens. A realm that signs XML with ML-DSA
(`keys.signerModel` `hybrid-groups`) now signs WS-Trust responses with it too,
where they were refused before (`STS-WSTRUST-0086`). XML Encryption
encapsulates to any recipient whose certificate holds an ML-KEM key — a
WS-Trust response recipient, a SAML service provider's encryption key from its
metadata — with an HKDF-derived content key, in the wire form the identity
protocol debugger writes. RSA and EC recipients and every default are
unchanged. A malformed ML-KEM EncryptedKey is refused with `STS-KEYS-0277`
to `STS-KEYS-0280`. See
[Post-quantum encryption → XML Encryption with ML-KEM](post-quantum-encryption.md#xml-encryption-with-ml-kem)
and [WS-Trust → Post-quantum algorithms](ws-trust.md#post-quantum-algorithms).
