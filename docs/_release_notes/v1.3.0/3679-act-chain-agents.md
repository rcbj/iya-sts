---
title: "An agent's token names the application the person signed in to"
kind: changed
issue: 3679
---

A token issued for a person through applications, agents or both now names
every party in `act`, back to and including the application the person
signed in to. Before, a token an agent was issued named the agent and the
agents above it, and the application the person had signed in to was missing
when it was not the agent's own. Every token issued from the agent's token
now carries that application beneath the agents too: a downstream delegation
actor's token, whether the actor is registered as an application or as an
agent, a token
handed on to another agent, a refreshed token, the delegates of a SAML
assertion over WS-Trust, and an identity assertion with the actor profile on.

A party is named once. When the person signs in to the agent itself, the
agent's own client is not added. The application is named only from a token
this realm signed and verified. The outermost actor is unchanged, and no
authorization decision reads the entries beneath it. See
[the `act` chain with agents](../v1.3.x/agent-tokens.md#the-act-chain-with-agents).
