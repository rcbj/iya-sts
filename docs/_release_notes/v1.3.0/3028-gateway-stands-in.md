---
title: "A gateway in front of an agent is an application"
kind: added
issue: 3028
---

A gateway that exchanges an agent's token for a tool's no longer has to be
registered as an agent with a delegation of its own. List the gateway's
client in `oauthDownstreamDelegationActor`, a new attribute, on the application of the
agent's client.
The gateway can then exchange a token this realm issued to the agent and
addressed to the gateway itself (its `aud` names the gateway's client or an
audience of the gateway client's application), and
the exchange is decided as the agent's, on the person's delegation: the same
audiences, scopes, operations, holds, approvals and expiry. The token it gets
names the gateway acting for the agent in `act`. Any other client that is not
an agent is still refused when the token's `act` names an agent
(`STS-AGENT-0110`).
