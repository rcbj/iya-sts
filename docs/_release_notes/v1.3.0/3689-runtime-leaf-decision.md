---
title: A call made with an agent's token decides its most recent delegation, and checks the earlier ones are still live
kind: changed
issue: 3689
---
When an agent's token is used (an AuthZEN evaluation about the agent, an
external authorization check, introspection, or any other use of the
token), the realm decides the delegation the token was issued on in full,
with the realm's agent policy, and checks every earlier delegation in the
chain only for whether it is still live: not revoked, suspended or past its
expiry, no hold for the person at the host of an agent above, no agent
above suspended or marked as compromised, every sponsor still enabled, and
the person still enabled. Each hop is still decided in full when it is
made, at the token exchange or issuance that creates it.

Narrowing an earlier delegation, adding to a never list of an agent above,
or adding an operation class to a host above now takes effect at the next
token exchange instead of at the next call. Until then the token keeps
working, and introspection reports the scopes and operations it was issued
with. Revoking or suspending an earlier delegation, placing a hold, or
suspending or disabling a party on the chain still refuses the next call,
and introspection reports such a token as not active
([What the decision combines](agent-authorization.md#what-the-decision-combines)).
