---
title: "A key-bound ID Token is proved in a GNAP grant request"
kind: security
issue: 3548
backport: "1.2.x, 1.1.x"
---

An ID Token bound to a key (`cnf.jwk`) is accepted as a user assertion in a
GNAP grant request only where that key signed the request. It is not taken
from any other request, and a request with no other assertion is refused
`unknown_user`, recorded as `STS-GNAP-0074`. An ID Token with no key needs no
such proof.
