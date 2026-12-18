---
title: Unknown opaque access tokens at every door count against one limit across the cluster
kind: changed
issue: 2935
---

On a cluster, an unknown opaque access token presented to an API or other
resource was counted against the address's limit only on the node that
answered it, so a caller spreading requests over several nodes had that
limit on each node. It is now also counted in the limit every node shares,
as it already was at introspection, revocation and the Management API.
Each node still answers from its own count, raised as soon as the shared
count is past the limit, so at most one round trip's worth of extra
requests per node is answered before the limit applies. Nothing changes on
a single node or with no shared store. No setting, no upgrade step.
