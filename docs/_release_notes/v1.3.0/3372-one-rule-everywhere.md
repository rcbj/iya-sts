---
title: "Paths in log lines, conferred roles, and owners of service accounts"
kind: security
issue: 3372
backport: "1.2.x, 1.1.x"
---
The log lines of a refused cross-origin request and of a contained fault no
longer write the id of a pending sign-in that is in the request's path; it is
replaced by `(redacted)`, as in every other line. A dynamic selectable role
is conferred by no client, whatever its directory entry says. A service account
that holds `PIV_KEY_RECOVERY` is closed to its owners, as one that holds
`REMOTE_PEPS`, `XACML_USER` or `AUTHZEN_PEPS` already was. The 1.1.x line
has only the log lines; it has neither of the two roles.
