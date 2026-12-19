---
title: "A WS-Federation token is encrypted to a relying party that registered a certificate"
kind: added
issue: 2981
pr: 2986
---

The WS-Federation identity provider encrypts the token to a relying party
whose application entry carries `samlEncryptionCertificate`. It signs the
token first. A SAML 2.0 token is sent as an `EncryptedAssertion`, and a SAML
1.1 token as an `xenc:EncryptedData` in `RequestedSecurityToken`. The content
cipher is AES-256-GCM, and the key is wrapped with RSA-OAEP (SHA-256) or
agreed by ECDH-ES. A relying party with no certificate gets its token
unencrypted, as before.

In product mode, a registered certificate that cannot be used refuses the
sign-in (`STS-WSFED-0034`) instead of sending the token in clear. A
certificate the realm's PKI policy refuses is refused in both modes
(`STS-WSFED-0033`). This service's own WS-Federation relying party decrypts
both token types. See [Configure WS-Federation](configure-ws-federation.md#encrypt-the-token).
