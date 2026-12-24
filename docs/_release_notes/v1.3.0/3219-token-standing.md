---
title: An access token is judged in the realm that issued it
kind: security
issue: 3219
pr: 3220
backport: "1.2.x, 1.1.x"
---
Whether an access token still stands is asked in one place, in the realm that
issued the token, whichever realm the request is about: whether it was revoked,
whether its account is disabled or awaits a decision, and whether its sign-on
session is still open. The management API and the reports API both ask it there.

* A request is answered 503 when the token register, which says which sign-on
  session a token was issued on, cannot be read: `STS-API-0154`,
  `STS-REPORT-0064`, and `STS-ACCOUNT-0102` at the account API. Trying again is
  right. An account or a session that cannot be read is refused with 401, as a
  disabled account or an ended session is.
* A stored record that could not be read is no longer remembered as one that
  does not exist; the next request reads it again.
* Revoke a token in the realm that issued it. A token of another realm is now
  refused with `STS-ADMIN-1137`, and the answer names the realm to do it in. It
  used to be answered as revoked, with no effect.
* The reports API records a token refused because its account's registration
  awaits a decision under `STS-SREG-0014`, with an `authentication.refused`
  audit event, as the management API does. The answer the caller sees is the
  same as before.

Nothing has to be changed after upgrading.
