---
title: "Requested names do not use up the authorization servers"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
Anybody could fill the list of named authorization servers with requests, and an
administrator could then create none. A name nobody configured now gives way.
