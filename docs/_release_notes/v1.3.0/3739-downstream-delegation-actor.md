---
title: "A downstream delegation actor of an agent is named for what it is"
kind: changed
issue: 3739
pr: 3740
---
The party an agent's delegation is presented through, acting downstream on
it, may be a product in front of tools or another AI agent. Its 1.3.0 names
said gateway, and are renamed before they are released:

| Was | Is |
|---|---|
| the application attribute `oauthAgentGateway` | `oauthDownstreamDelegationActor` |
| the realm setting `agents.approvalCarriesToGateway` (`STS_AGENTS_APPROVAL_CARRIES_TO_GATEWAY`) | `agents.approvalCarriesToDownstreamActor` (`STS_AGENTS_APPROVAL_CARRIES_TO_DOWNSTREAM_ACTOR`) |
| the page *Agent gateways* | [Downstream delegation actors](downstream-delegation-actors.md), with the old address redirecting |

No released version has either name, so nothing has to be changed after
upgrading from 1.2.x. An installation running a development build of 1.3.0
sets the attribute and the setting again under their new names.
