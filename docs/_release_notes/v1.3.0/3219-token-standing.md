---
title: An access token is judged in the realm that issued it
kind: security
issue: 3219
backport: "1.2.x, 1.1.x"
---
Whether an access token still stands is asked in one place, in the realm that
issued the token, whichever realm the request is about: whether it was revoked,
whether its account is disabled or awaits a decision, and whether its sign-on
session is still open. The management API and the reports API both ask it there.

* A request is answered 503 when those records cannot be read, under
  `STS-API-0154` or `STS-REPORT-0064`. Trying again is right.
* Revoke a token in the realm that issued it. A revocation recorded in another
  realm has no effect on it.

Nothing has to be changed after upgrading.
