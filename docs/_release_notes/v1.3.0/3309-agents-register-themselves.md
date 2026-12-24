---
title: "Agents can register themselves"
kind: added
issue: 3309
---
An agent can register itself at the client registration endpoint, with OAuth
2.0 Dynamic Client Registration (RFC 7591) and one extension member,
`agent_registration`. One request makes a client and a **pending** agent that
holds it, or neither. The agent can do nothing until its owner or an
administrator activates it. It is off until `agents.registrationSponsor` names
the person who answers for such agents, and by default only an agent described
in a trusted software statement may register. The extension is ours, and
[its specification](../v1.3.x/agent-registration.md) is public.
