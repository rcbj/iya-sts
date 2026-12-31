---
title: "An AuthZEN question about an agent's work is decided on its delegation, whoever the subject is"
kind: security
issue: 3028
backport: "none — agent identity is on the develop line only"
---
A question to `/access/v1/evaluation`, `/access/v1/evaluations` or a search
whose subject is a downstream delegation actor of an agent (a client, or its
application, that the agent's application lists in
`oauthDownstreamDelegationActor`), or whose `context.sts_agent` names a
delegation, a session, a transaction or a client, is decided as the agent of
the delegation it names, with that delegation, its chain and every hold on
it, and then by the realm's own policy as before. One that names no
delegation, or a delegation of an agent the actor does not act for, is denied
(`STS-AGENT-1075`). A downstream delegation actor counts only while an agent
of the realm that has not expired, been revoked or been terminated (a
suspended one included) holds the client whose application lists it, under a
credential that is not revoked. A plain id of a person's type with no
`context.sts_agent` is decided as that person, and an application that no
agent's application lists as its downstream delegation actor is decided by
the realm's own policy. A remote PEP's edge PDP forwards every question whose
`context.sts_agent` names an agent's work, whatever its subject.
