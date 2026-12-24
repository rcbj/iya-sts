---
title: "An agent's transactions are checked against versioned JSON Schemas on its entry"
kind: added
issue: 3267
---

Each agent's entry holds JSON Schemas for the transactions it names and for
the answers it gets. They are made when the agent is registered and when a
delegation names a new operation, and nobody has to supply them. A
consequential operation that does not say why is refused before a person is
asked. An agent that was registered before this release is not refused for it:
the missing reason is recorded, until a Security Administrator registers a
version.

A Security Administrator can register an MCP tool's `inputSchema`, or a schema
of their own, for one operation. The approval page tells the details a schema
describes from those that are only what the agent wrote. A stored version is
never changed or removed, by any door or role.
[What a request must hold](agents.md#what-a-request-must-hold)
has the rules.
