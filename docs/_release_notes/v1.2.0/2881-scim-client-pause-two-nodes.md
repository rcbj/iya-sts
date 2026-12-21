---
title: "An outbound SCIM client's pause is kept right when two nodes record it"
kind: fixed
issue: 2881
pr: 2926
---
On several nodes, a success recorded at one node and a failure recorded at
another at about the same time could leave an outbound SCIM client paused
after its service provider had answered, and two nodes' failures could lose
one count, ending a pause early. Each node's copy of the pause is now merged
rather than written over the other's: a success that ends the pause stands
over a failure counted on an older copy, and within one run of failures the
larger count and the later end are kept. The worst either fault caused was a
delivery delayed by one backoff or retried one backoff early. No setting, no
upgrade step.
