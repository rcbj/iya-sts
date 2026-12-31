---
title: "The companion's tools can be called directly, with proof of the token's key"
kind: added
issue: 3028
---

The companion's demonstration services (development only) now take a
DPoP-bound token from an agent that calls them with no downstream delegation actor in between.
The service checks the proof itself (RFC 9449): the token's key, the method,
the address, and that the proof was not used before. A bound token sent
without a proof is refused, as it was. A service's `application` setting
names the application it asks Iya-STS as. Without it, a service asks as the
downstream delegation actor's application, as before.
