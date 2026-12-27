---
title: "Envoy external authorization"
kind: added
issue: 3257
---

A gateway can now ask Iya-STS about each request with Envoy's external
authorization, the gRPC method `envoy.service.auth.v3.Authorization/Check`, on
the service's own HTTPS port. It is a layer over the AuthZEN API: the realm's
policies and each agent's delegation decide, and every decision is audited.
It was tested with Envoy and agentgateway.

It is off by default. Turn it on for a realm with `authzen.extAuthz`. An
application has new gateway rules (`appExtAuthzRule`) that say which action and
resource a request is, one act that adds the rules of an MCP server, and a
policy template that goes with them. A request with no rule is refused. See
[Envoy external authorization](external-authorization.md).
