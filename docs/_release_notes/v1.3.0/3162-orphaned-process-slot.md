---
title: "A Root replaced while a process re-issues its listener no longer leaves that listener on the old chain"
kind: fixed
issue: 3162
pr: 3163
backport: "1.2.x"
---

Suppose a process wrote its own listener certificate at the same moment as
another process published a new Root. The process could then rebuild its
certificate branch under the old Root and write it over the new one. Its
listener then held the new Root with a branch that did not chain to it, and
never presented a chain under the new Root until the next replacement. That
process now waits for the new branch to arrive, as the listener's own
reconcile already did, and certifies its listener from it.
