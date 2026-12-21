---
title: "Post-quantum support, stated on one page and on every protocol's page"
kind: added
issue: 2684
pr: 2688
---
Two new pages say plainly what the service already does.
[Post-quantum cryptography support](post-quantum.md) goes through every use
of public-key cryptography (transport, tokens, PKI, authentication,
credentials, mail, data at rest) and gives, for each, the post-quantum and
hybrid algorithms, the default, the standards and the settings.
[Supported algorithms](supported-algorithms.md) lists every signature
algorithm the service knows on every surface (JOSE, COSE, XML Signature,
X.509, CMS, HTTP Message Signatures, TLS, Data Integrity, DKIM). It is
generated from the service's algorithm table and checked against it.

Each protocol's page now has a *Post-quantum support* section that links to
its surface there and to the live `GET /crypto/metadata`. The `README.md`
and the documentation's front pages state the support at the top.

**Corrected.** DPoP accepts every post-quantum JWS algorithm, not only
ML-DSA ([Endpoints](endpoints.md)). The console's *JWK Thumbprint* row on
`/admin/crypto-metadata` no longer says the `AKP` key type has no thumbprint.
RFC 9964 defines it, and DPoP binds through it.
