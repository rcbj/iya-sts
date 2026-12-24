---
title: "Many signed client requests at once in a new realm are no longer refused"
kind: fixed
issue: 3293
---

In product mode, when the first signed client requests of a realm
(`private_key_jwt`, or a JWT or SAML assertion as a grant) arrived in a burst,
about seventeen or more at once, some were answered 401 for a moment, and
`STS-KEYS-0245` and `STS-STORE-0046` were logged. The service now waits until
it may seal the record of each request, and then answers it.

With the store unavailable, such a request is refused as before. There is
nothing to do after upgrading.
