---
title: "The two settings of a client's fetched keys say they are each process's"
kind: changed
issue: 3435
---

The descriptions of `oauth2.clientJwksCacheS` and `oauth2.clientJwksRefetchS`
now say that each process of the service keeps its own copy of the key set
behind a client's `jwks_uri`, and counts the time to the next fetch on its own.
A service with several request workers can therefore fetch one key set once in
each, and one worker can see a rotated key before another. The description of
`oauth2.clientJwksCacheS` also says what zero does: a set is kept for one
second. Only the descriptions changed, not the behavior.
