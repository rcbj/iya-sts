---
title: "A session that ended is gone at once in the process that ended it"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
With the session window on (`authn.sessionWindow`, PostgreSQL), a session list
read in the operation that ends a session no longer brings that session back
into the memory of the process that ended it.
