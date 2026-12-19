---
title: "A realm removed on another node no longer fails this node's writes"
kind: fixed
issue: 2621
pr: 2622
---

On a cluster or in cells, a realm removed on one node reached the others a
moment later. Until then, a node still holding a change to one of that
realm's directory entries retried its store write six times and answered
every request in it, in every realm, `503 temporarily_unavailable`
(`STS-STORE-0066`). The node now asks the database itself whether the realm
was removed, and if it was, leaves that one change out with a warning
(`STS-STORE-0191`) and saves the rest of the write. A realm the database
still holds, one it never held, one being retired, and one removed and
created again under the same name are never treated as removed: a change to
one of those that cannot be read is refused as before. In cells, a cell asks
the global database, which holds the realm list.
