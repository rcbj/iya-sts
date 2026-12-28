---
title: "An agent's transaction is approved and used once in the whole realm"
kind: added
issue: 3282
---

In a service of several cells, a transaction of a delegation is one request
whichever cells the agent asks in. It is approved once and used for one token.
A second cell answers that it was asked for elsewhere (`STS-AGENT-0585`), or
that it is not the same transaction (`STS-AGENT-0491`). A transaction that a
standing approval covers is used once in the realm too.

Where the record that the cells share cannot be read or written, nobody is asked
and nothing is issued. The token endpoint now answers that with
`temporarily_unavailable` and HTTP 503 (`STS-AGENT-0496`), and the same request
can be sent again. See [People in other cells](agents.md#people-in-other-cells).
