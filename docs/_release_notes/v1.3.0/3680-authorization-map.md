---
title: "Documentation: one map of where authorization is decided"
kind: changed
issue: 3680
---
The [Authorization overview](../v1.3.x/authorization.md) is now a map of
every place Iya-STS makes an authorization decision: at sign-in, consent and
delegation, issuance, token exchange, refresh, on each call at a resource or
a gateway, and in administration. One table gives each decision point with
when it is made, who asks for it, what decides it and whether it is asked
again later, and a diagram shows the layers. A section says which decisions
are fixed in a token and which are read again on each use, and a worked
example follows an agent acting for a person through every decision point.

The page also corrects two statements: not every decision is an editable
XACML policy (the agent boundary policy is built in, and the realm's agent
policy can only refuse), and the issuance policy's question about an RFC 9396
detail's type is asked before the detail is checked against the type's
definition. The pages on XACML, agent authorization and governance, UMA, GNAP
and AuthZEN link to it.
