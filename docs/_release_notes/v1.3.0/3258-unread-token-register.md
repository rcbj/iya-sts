---
title: A renewal waits for a token register that cannot be read
kind: security
issue: 3258
pr: 3290
backport: "1.2.x, 1.1.x"
---
A renewal is refused while the token register cannot be read, and a
revocation is not counted as done while a token it is about cannot be read.

* The refresh grant answers 503 `temporarily_unavailable` (`STS-OAUTH-1034`).
  Nothing is spent, and the same refresh token works later.
* `POST /oauth2/revoke` answers 503 `temporarily_unavailable`
  (`STS-OAUTH-1035`) where not every token of the grant could be read. Send
  the request again.
* A role, a group membership or a permission taken away, a sign-out, a
  withdrawn consent, a device reported as compromised, a received signal and
  a withdrawn signing key stand as before. The `oauth2.authorization-revocation`
  job revokes the tokens that could not be read then, and tries until it is
  done. On 1.1.x, which has no such job, a withdrawal logs
  `STS-OAUTH-1035`.
* Revoking every token of a subject in the console says when it is not
  finished (`STS-ADMIN-1139`).

Nothing has to be changed after upgrading.
