---
title: "Verifiable credentials with idptools.com: issuance and presentation, in two videos"
kind: added
issue: 2516
pr: 2517
---

A new page, [Verifiable credentials with idptools.com](verifiable-credential-videos.md),
carries two narrated videos. In the first, iya-sts issues a credential over
OpenID4VCI to idptools.com's browser wallet, through every optional step the
wallet supports: signed metadata, the issuer's DID and its linkage,
`authorization_details`, DPoP, a batch, encrypted request and response,
notification and refresh. In the second, the wallet presents it back to
iya-sts's Verifier over OpenID4VP, by reference and encrypted, then under
SIOPv2, and is refused once the credential is suspended. The only setup is
one application, made on camera.
