---
title: "A change to a directory entry that was just deleted and made again is no longer lost"
kind: security
issue: 3327
backport: "1.2.x, 1.1.x"
---

Where several processes serve one store (request workers, a cluster, cells), a
change made to an entry right after it was deleted and made again under the
same name could be answered as done and not be stored.

* An entry made again is a new entry at every process.
* A change of an entry that another process has since deleted is refused with
  a 503 and `Retry-After` (LDAP: `unavailable`, 52) instead of being answered
  as done (`STS-STORE-0216`). Everything the request wrote is put back, and it
  can be sent again.
* One entry created at two processes at the same moment is still one entry
  that holds what either added. The one committed first keeps its
  `entryUUID`, and the other's is still recognized as its alias. Until now the
  lower of the two values was kept.

**Upgrading.** Nothing to run.
