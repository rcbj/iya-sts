---
title: "Policies: one root, one change at a time"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
On several nodes, two policy edits at once no longer overwrite one another, and
two changes of the root no longer leave two roots, which decide nothing. A
disabled root gives its place to the next one, and a promotion that is refused
leaves the root as it was.
