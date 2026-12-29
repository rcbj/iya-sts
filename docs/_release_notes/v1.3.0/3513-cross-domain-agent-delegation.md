---
title: Cross-domain agent delegation
kind: added
issue: 3513
---
An agent that works for a person at one organization can reach an application
that trusts another authorization server, with the person, the agent and every
agent between known on the way. Cross-domain agent delegation is this
service's name for ID-JAG together with the drafts that say who is acting, how
work is continued at a further service, which issuers are believed and how it
is all taken back. Two domains that share no identity provider use the chained
form, with the JWT authorization grant of
[RFC 10092](https://www.rfc-editor.org/rfc/rfc10092). The documentation now
has one set of names for
[the kinds of agent delegation](../v1.3.x/agent-identity.md#the-kinds-of-agent-delegation). The parts that follow drafts are off until you turn them on. See
[Cross-domain agent delegation](../v1.3.x/cross-domain-agents.md).

**In product mode an identity assertion (ID-JAG) has to be bound to a key the
client proves.** Set `oauth2.identityAssertionBinding` to `optional` in a
realm whose partners issue assertions that name no key.
