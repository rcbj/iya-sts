---
title: "An agent works in every cell, wherever its owner is homed"
kind: added
issue: 3259
---

In a service of several cells, a person's entry is only in the cell they are
homed in. Another cell now asks that cell whether the owner, the sponsor, an
operator, or the delegator of an agent stands, and which of their groups count.
So an agent can be registered, delegated to, and used in any cell. The answer
holds for one request. The realm's transfer rules
(`cells.permittedTransfers`) apply to the question. Where the home cell may not
or does not answer, the request is refused as unavailable, and the audit record
carries `STS-CELL-0219` or `STS-CELL-0220`. See
[People in other cells](agents.md#people-in-other-cells).

A transaction that waits in another cell is on the person's **Agent approvals**
page at home, and is answered from there. Where the realm does not permit the
transfer, the page shows how many wait and links to that cell's own page. See
[In a service of several regions](agent-approvals.md#in-a-service-of-several-regions).

Between cells, a request that changes something is no longer sent to a second
node after a connection to the first one was made.
