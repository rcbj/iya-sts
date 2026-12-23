---
title: "A conditional access cap applies to GNAP tokens"
kind: security
issue: 9999
backport: "1.2.x"
---
A conditional access policy's `restrict-token` action capped the lifetime and
the scopes of an application's OAuth tokens, and had no effect on its GNAP
ones. It now caps a GNAP access token's lifetime and rights, and the lifetime
of an ID Token released with a GNAP grant.
