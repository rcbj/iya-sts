---
title: "No message-signing or TLS client certificate is issued under the realm's RSA floor"
kind: fixed
issue: 2595
pr: 2600
---

A product realm issued an RSA-2048 message-signing certificate, and the
first WS-Trust request signed with it was refused (`STS-WSTRUST-0045`,
under `saml.xmlSignatureMinRsaBits`). Now:

- **`issue-signing-certificate`** (a person's or an application's, on the
  console and `/admin-api`) refuses an RSA size under the stricter of
  `saml.xmlSignatureMinRsaBits` and `keys.peerRsaMinBits` with
  `STS-PKI-0329`, naming the setting.
- **A TLS client certificate** (`issue-tls-client-certificate` and the
  portal's) refuses an RSA size under `keys.peerRsaMinBits`, which the
  certificate would meet when it is presented.
- **With no `keyAlg` named**, each is issued with RSA-2048 where the realm
  admits it and otherwise the smallest RSA size it does.
- **The console's and the portal's key pickers** offer only the sizes the
  realm admits, and so do the RFC 7523 and RFC 7522 key-pair pickers on a
  person's and an application's Credentials tab.
- **An RFC 7522 key pair** is held to `saml.xmlSignatureMinRsaBits` in
  development too, where an operator has raised it, as the XML verifier
  already did (`STS-PKI-0328`).

Each floor is read in the realm the certificate is issued in, when it is
issued. The `keyAlg` values the API accepts are unchanged, and a key
already issued or grandfathered is untouched.
