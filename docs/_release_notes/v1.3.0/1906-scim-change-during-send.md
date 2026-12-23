---
title: "A change made while an outbound SCIM delivery is being sent is no longer lost"
kind: security
issue: 1906
pr: 3193
backport: "1.2.x, 1.1.x"
---

In a cluster, a person or group could be changed through one node while
another node was sending that same resource to a SCIM client's service
provider. The delivery could then be marked sent without the change, and the
service provider kept the old values until the next change or reconciliation.
Each delivery now records which changes its send included, and one that was
not included is sent by the next delivery sweep.
