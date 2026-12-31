---
title: "An agent's authorization decision is about the token's current actor"
kind: fixed
issue: 3683
---
An authorization decision about an AI agent's call, over AuthZEN or Envoy
external authorization, is about the token's current actor, as RFC 8693
section 4.1 describes: the outermost `act`, or the agent the top-level `actor`
claim names where the current actor is the token's own client. A downstream
delegation actor registered as an application can now be used with external
authorization: the decision is about the agent the person delegated to, and
the actor must be the token's client and be named in that agent's
application's `oauthDownstreamDelegationActor`, or the call is refused
(`STS-AGENT-1054`). An earlier actor in a nested `act` is never what a
decision is about, and a hold on any party in the chain still refuses the
call. Nothing needs to be configured.
