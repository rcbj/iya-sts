---
title: "Only what an XML signature covers is read"
kind: security
issue: 3128
pr: 3129
backport: "1.2.x, 1.1.x"
---

Upgrade if this service accepts sign-ins from a SAML 2.0, SAML 1.1 or
WS-Federation partner, or SAML assertions at WS-Trust. A signature on a SAML
message or assertion is now accepted only when it is over the element this
service reads, and only when the `ds:Signature` element holds a signature and
its key and nothing else (`STS-KEYS-0267`). Before, content the signer had
not signed could be read as signed. Nothing needs configuring. A partner that
puts a `ds:Object`, or an element of its own, in its signatures is refused.
