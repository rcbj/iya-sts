---
title: "An agent is registered on a page of its own, and its people are found by a search"
kind: added
issue: 3256
---
**Directory → Agents → New agent** registers an agent, and marks the owner and
the sponsor as required. There and on the agent's own page, the owner, the
sponsor, the deputy and the operators each have a search, with the results
five at a time. A person who has been deleted stays on the agent until another
is chosen, and saving another field is not refused because of them.
[Registering an agent](../v1.3.x/agents.md#registering-an-agent--adminagentsnew)
has the details, and `GET /admin-api/agents/new` answers the fields.
