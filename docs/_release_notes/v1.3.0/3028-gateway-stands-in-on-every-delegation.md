---
title: "A downstream delegation actor stands in on a delegation handed on, and with nobody present"
kind: changed
issue: 3028
pr: 3659
---

A downstream delegation actor listed in `oauthDownstreamDelegationActor` can
now exchange a token an agent was given on a delegation another agent handed
on to it, and a token the agent was issued with its own credential to run
with nobody present. Each exchange is decided on the delegation the token was
issued on: its scopes, audiences, depth and expiry hold, a delegation
suspended or revoked anywhere above it refuses the exchange, and an act that
needs a person's approval still asks for it.

The token the actor gets names the actor outermost in `act`, over every agent
in the chain. A token issued later from the actor's token, such as a SAML
assertion asked for over WS-Trust, names the actor where it acted, as this
service recorded it when it issued the actor's token. Registered as an
application, the actor holds no delegation and adds no hop. It is issued no
refresh token on these exchanges, and exchanges the agent's token again
instead. With nobody present, the token names no actor.
