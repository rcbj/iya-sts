---
title: "A gateway also registered as an agent is offered as a place on the delegation form"
kind: changed
issue: 3028
---

In the user portal, a person delegating to an agent whose application names
its gateway in `oauthAgentGateway` is offered the gateway's permissions, and a
grant that names no audience includes the gateway's, also where the gateway is
registered as an agent. The gateway's agent is still listed as the agent the
requests go through. The application of any other agent is still offered as
an agent only.

So a gateway registered as an agent needs the same three applications as a
gateway that is an application only: the agent's, the gateway's and the
service's. No further application for the gateway is needed.
