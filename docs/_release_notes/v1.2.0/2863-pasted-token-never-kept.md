---
title: A token pasted on the console to revoke or restore is never kept
kind: security
issue: 2863
pr: 2871
backport: "1.1.x"
---

Revoking or restoring a token on `/admin/tokens`, `/admin-api/tokens` or
`/admin-api/logout` took a pasted value this service could not read a `jti`
out of as the `jti` itself: an opaque access token, another realm's
encrypted token or a malformed JWT. The value was then kept in full in the
persisted set of revoked tokens, written to the log, and repeated in the
answer.

Such a value is now refused (`STS-ADMIN-1133`), and the action neither
stores, logs nor repeats it. (In development mode, debug-level request
logging still records request bodies, this one included.) An opaque access token this realm issued is revoked by
the `jti` it carries. A bare `jti` is accepted when this realm knows it;
for one it has forgotten, paste the token itself.
