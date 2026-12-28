---
title: Cross-Domain Agent Delegation
kind: added
issue: 3513
---
An agent that works for a person at one organization can reach an application
that trusts another authorization server, with the person, the agent and every
agent between known on the way. Cross-Domain Agent Delegation is this
service's name for ID-JAG together with the drafts that say who is acting, how
work goes on to a further service, which issuers are believed and how it is
all taken back. Two domains that share no identity provider can use the JWT
authorization grant of [RFC 10092](https://www.rfc-editor.org/rfc/rfc10092)
instead. The parts that follow drafts are off until you turn them on. See
[Cross-Domain Agent Delegation](../v1.3.x/cross-domain-agents.md).

**In product mode an identity assertion (ID-JAG) has to be bound to a key the
client proves.** Set `oauth2.identityAssertionBinding` to `optional` in a
realm whose partners issue assertions that name no key.
