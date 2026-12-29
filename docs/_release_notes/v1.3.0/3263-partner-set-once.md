---
title: "A partner's Security Event Token is acted on once"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
A Security Event Token from a federation partner is acted on once, also when
several copies arrive together and after the list of received tokens has dropped
it. A token that was refused no longer keeps the partner's own token with the
same `jti` from being acted on. While a copy is being handled the partner is
answered HTTP 503 with `Retry-After`. A token without an `iat` is refused, and
one issued more than 29 days ago is recorded and not acted on.
