---
title: An approval for an agent carries over to its downstream delegation actor registered as an agent
kind: added
issue: 3585
---
Where a downstream delegation actor, another agent or a product, is registered
as an agent directly below the agent a person approved a transaction for, the
approval counts for that actor's agent too. The actor's agent has to be on a
delegation passed on by that agent and named as its downstream delegation
actor in `oauthDownstreamDelegationActor`, the call has to be for the same
transaction and audience, and the person who approved has to be the one the
delegation begins with. Only a token exchange spends the approval. A decision
about the actor's agent counts it only once it is spent, and then as the
service's one yes, the same as for the agent itself, whichever of the two
agents it is about. A hold, a suspension, a revocation or a compromise mark
anywhere in the chain still refuses. Audit rows name both agents. AuthZEN,
external authorization, the token exchange and the exchange of a token issued
on an approval all decide it the same way.

The realm setting `agents.approvalCarriesToDownstreamActor` turns it off, and
is on by default. Off, the actor's agent needs an approval of its own; a token
it was already issued on a carried approval lives out its lifetime, at most
`agents.approvedTokenLifetimeS`. The downstream delegation actor is read when
the approval is used, so changing `oauthDownstreamDelegationActor` moves the
carry-over to the actor it names. New refusals are recorded under
`STS-AGENT-1020` (another person approved), `STS-AGENT-1021` (another
transaction under the same id, or another audience) and `STS-AGENT-1022` (it
could not be read). A token exchange that leaves an approved transaction out
of the token it issues, because the agent exchanging is neither the approved
agent nor its downstream delegation actor or the setting is off, is recorded
on its audit row under `STS-AGENT-1023`.

The actor's agent does not have to name the transaction in its exchange: the
token issued carries the approved `agent_transaction` entry from the subject
token, and no other `authorization_details` type.

Nothing has to be changed after upgrading.
