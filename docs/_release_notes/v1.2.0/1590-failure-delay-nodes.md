---
title: The growing wait after a refused password counts every node's refusals
kind: security
issue: 1590
pr: 2899
backport: "1.1.x"
---

The wait after each refused password (ASVS 5.0.0 6.3.1) was counted in a
row each node read, added to and wrote back. On several nodes, refusals
made at the same moment counted about once, so guessing at several nodes at
once kept the wait short. Where the service shares rate-limit windows (on
PostgreSQL), each refusal is now also counted there in one atomic step, and
the wait is the longer of the two counts. While the shared count cannot be
read, each attempt waits the longest wait (STS-HTTP-0038). A node on an
older build neither counts nor reads the shared count, so during a rolling
upgrade this holds once every node runs this build.

When the rate-limit table reached its cap, the oldest entries were dropped
at every node, so many fresh names could evict the entry of a name being
guessed. The cap now drops finished entries first, then those that counted
least.
