---
title: "A signed XML document can carry nothing inside its signature but the signature"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
An enveloped XML signature does not cover its own contents. A document that
places any other element inside its `ds:Signature` is now refused everywhere
this service verifies one, and WS-Trust reads a delegated token's subject,
audiences and delegates from the signed assertion alone. Before this, a holder
of one validly signed assertion could be accepted by WS-Trust as somebody else.
**Upgrade if you accept WS-Trust `OnBehalfOf` or `ActAs`, or a partner's SAML.**
