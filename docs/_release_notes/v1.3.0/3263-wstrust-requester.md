---
title: "WS-Trust signs no application in, and tells nobody from a person named anonymous"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
A WS-Trust request authenticated by an application's client secret, or by its
own assertion or JWT, no longer starts a browser session. A person whose name is
`anonymous` is treated as that person. A refused request is recorded in the
sign-in attempts under the requester's own name, never under one named inside
its `OnBehalfOf`, `ActAs` or target.
