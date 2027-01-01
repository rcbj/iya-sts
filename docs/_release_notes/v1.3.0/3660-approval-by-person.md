---
title: An approval of an agent's transaction keeps who gave it
kind: changed
issue: 3660
---
The approval of an agent's transaction keeps the subject of the person who
answered it beside their username. Whether it carries over to the agent's
downstream delegation actor is decided by that person, so it is the same after either of them is
renamed. A standing approval keeps the subject as well. An approval stored by an
earlier build of develop does not say who gave it and does not carry over: the
transaction is approved again. Nothing has to be changed after upgrading.
