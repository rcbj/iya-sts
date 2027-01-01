---
title: "A hold or a compromise reaches every agent below on the delegation chain"
kind: changed
issue: 3028
---
A restriction hold on the host of an agent stops every agent below it on its
delegation chain, for the same person, whatever host that agent runs on: a
downstream delegation actor registered as an agent below the calling agent's
delegation is
stopped with it. The token such an agent already holds is not active at
introspection, is refused as a subject token at the token exchange and at
renewal, and its AuthZEN and external authorization questions are denied.
Once the hold is lifted it is good again, if it has not expired. Every host
the agent above has a credential for counts, whatever that credential's
status. An agent above it that is marked as compromised refuses it in the
same way. Each refusal is recorded under a code of its own
(`STS-AGENT-0986` and `STS-AGENT-0987`). The chain is the one the realm
stored for the delegation the token was issued on. A host with a hold in
force at it is not deleted and is not given another application or client
id until every hold at it is lifted (`STS-AGENT-0988`, `STS-AGENT-0989`).
The hosts of an agent include every host it was issued a token on, and
every host its client ids and platforms were on before they moved, so a
hold there still stops it after its application is deleted, its client id
is taken off the application, its host names another application, or a
platform names another host or is removed. Where that cannot be recorded,
the change is refused (`STS-AGENT-1006`, `STS-AGENT-1007`).
See
[Restriction holds](agents.md#restriction-holds).

Nothing has to be changed after upgrading.
