---
title: "A downstream delegation actor of an agent can be an application"
kind: added
issue: 3028
---

A downstream delegation actor, the party an agent's delegation is presented
through and that acts downstream on it, such as a product in front of tools
or another agent, no longer has to be registered as an agent with a
delegation of its own to exchange the agent's token. List the actor's client
in `oauthDownstreamDelegationActor`, a new attribute, on the application of
the agent's client. The actor can then exchange a token this realm issued to
the agent and addressed to the actor itself (its `aud` names the actor's
client or an audience of the actor client's application), and the exchange
is decided as the agent's, on the person's delegation: the same audiences,
scopes, operations, holds, approvals and expiry. The token it gets names the
actor acting for the agent in `act`. Any other client that is not an agent
is still refused when the token's `act` names an agent (`STS-AGENT-0110`).
