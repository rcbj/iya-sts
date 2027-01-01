---
title: LiteLLM is tested in front of tools, as one application
kind: added
issue: 3028
pr: 3752
---
LiteLLM 1.108.36 is a fourth MCP gateway in the agent-gateway tests. Its
realm is three applications: the agent the person signs in at, the gateway
(the audience, the token exchange and the certificate), and the service.
A call the realm does not permit never reaches a tool, and one approved
payment is not paid again.
