---
title: "A GNAP request that waits for its owner is counted"
kind: fixed
issue: 3323
pr: 3324
backport: "1.2.x, 1.1.x"
---
A GNAP request that waits for its resource owner's approval on the portal is
counted on the GNAP monitor, as `ownerQueued` in the answer of
`GET /admin-api/gnap/monitor`. It was dropped, with the warning
`STS-GNAP-0650` in the log at each one. Nothing needs to be configured.
