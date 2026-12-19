---
title: Unknown opaque access tokens at every door count against one limit across the cluster
kind: changed
issue: 2935
pr: 2936
---

On a cluster, an unknown opaque access token presented to an API or other
resource was counted against the address's limit only on the node that
answered it, so a caller spreading requests over several nodes had that
limit on each node. It is now also counted in the limit every node shares,
as it already was at introspection, revocation and the Management API.
Each service process still answers from its own count, raised as soon as
the shared count is past the limit. A caller trying one token at a time is
refused after about the limit plus one per process. A burst sent to every
process at once can still be answered up to the limit at each, as before,
until the shared count comes back. Nothing changes on a single node or
with no shared store. No setting, no upgrade step.
