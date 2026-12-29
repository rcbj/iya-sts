---
title: Cross-domain delegation ends with the applications it came from
kind: changed
issue: 3513
---
**An identity assertion, and work continued from it, ends with every
application it descends from.** The assertion lists the applications its
subject token and its actor's access token came from. Continued work stops when
one of them has its registration withdrawn or its entry deleted, and each
later step's assertion lists the applications of the steps before it. A
Transaction Token carries the list of the access token it was made from. The
list is readable by whoever holds the assertion unless
`oauth2.sealOriginClients` is on. An assertion that would list more than 16
applications is refused.
