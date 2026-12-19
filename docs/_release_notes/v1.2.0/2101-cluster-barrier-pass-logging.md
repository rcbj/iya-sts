---
title: "An active-active node logs what its read barrier did for a request when that is worth knowing"
kind: changed
issue: 2101
pr: 3052
---
In `cluster.mode=active-active`, a node now writes an info line starting
`cluster barrier pass:` when a request waited 250 ms or more for the node
to catch up with the others, when the catch-up that let it through started
before the request arrived, or when there was no catch-up because the store
does not coordinate. Each kind of line is written at most once a second,
with a count of the ones left out. The `STS-AUTHN-0346` line (an account
selection ticket ignored) and the `STS-CLUSTER-0018` warning now end with
the node, the request pool ticket, how long the request waited, which
change-log pull let it through and where the node's copy of the change log
stands. The lines name no token, cookie or session identifier. At
`STS_LOG_LEVEL=debug`, the change-log follower now logs each row it
applies; before this change it stayed at `info` whatever the setting said.
