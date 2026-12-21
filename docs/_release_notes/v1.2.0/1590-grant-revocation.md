---
title: A revoked OAuth grant stays revoked on every node
kind: security
issue: 1590
pr: 2810
backport: "1.1.x"
---
In a service of several nodes, a grant revoked through Grant Management, the
console or a sign-out is revoked on every node, with every access token and
refresh token issued under it. This holds once every node runs this version.

**After upgrading a service of several nodes**, check that no grant revoked
earlier is still live: an upgrade does not end one. Compare the audit log's
`oauth2.grant-revoked` records with the grants the console lists under
*Grant Management* (`GET /admin-api/grants`), and revoke again any that
appears in both.
