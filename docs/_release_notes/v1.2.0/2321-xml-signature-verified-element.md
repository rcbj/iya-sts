---
title: "An XML signature vouches only for the element that is read"
kind: security
issue: 2321
pr: 2329
backport: "1.1.x"
---

Where this service accepts a signed SAML assertion, it now reads the subject,
audience and conditions from the same element whose signature it verified.
Before, a document could carry a genuinely signed assertion beside or inside
an unsigned one, and the unsigned one could be read. This affected
federation's relying party (SAML 2.0, SAML 1.1 and WS-Federation responses
from a partner), GNAP's SAML subject assertions, a SAML assertion presented
to WS-Trust, the RFC 7522 grant, and AuthnRequest and SP metadata signatures.
A document whose signed element is not the one this service reads is now
refused as unsigned (`STS-KEYS-0008`). Correctly signed responses, assertions
and requests are accepted as before. Upgrading is recommended for every
deployment that federates with partners or accepts SAML assertions.
