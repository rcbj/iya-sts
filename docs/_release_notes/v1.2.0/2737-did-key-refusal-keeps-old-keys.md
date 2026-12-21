---
title: "A refused DID key generation leaves an application's keys as they were"
kind: fixed
issue: 2737
pr: 2742
---

When the store refused the private half of a generated DID key, the new
public half stayed published with nothing able to sign for it, and with
`replace` the keys it replaced were already gone. A refused generation now
leaves the application's published keys exactly as they were.
