---
title: "a revoked GNAP grant stays revoked while its client is using it"
kind: security
issue: 1590
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

In a cluster, a GNAP grant revoked at one node while its client was continuing
or modifying it at another could come back: the client could go on using the
grant, and an access token it was given in that moment stayed active. A
resource owner's decision could be lost to a poll in the same way. On a single
node, the same could happen while an access token was being issued.

An ended grant now stays ended on every node. A continuation in progress as
the grant is revoked may still be answered, and the client's next request is
refused as `invalid_continuation`. A token issued in that moment is refused by
introspection at once. A resource server that reads the token status list
itself sees it revoked within about six minutes: five for the list to be
changed, and the minute it may be cached by default.

This holds once every node of the cluster runs this release.
