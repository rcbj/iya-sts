---
title: "A client registered from its own document has its client ID to itself"
kind: fixed
issue: 3618
---
Where several processes write one store, a client that registers from its
Client ID Metadata Document now claims its `client_id` as an application's
name before it is written, as every other way of naming an application does.
Two writes at once can no longer give the same URL to two applications. If
another write holds the name for too long, the client is answered
`503 temporarily_unavailable` (`STS-OAUTH-1114` in the log) and can try again.
