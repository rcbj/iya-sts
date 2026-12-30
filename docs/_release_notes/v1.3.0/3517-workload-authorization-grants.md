---
title: "An agent gets a workload grant for another service, and a platform is held to its own rules"
kind: added
issue: 3517
---
An agent can exchange its own token for a Workload Authorization Grant that
another authorization server redeems. The client's application lists the
servers it may be for, in `oauthWorkloadGrantAudience`. With nothing listed,
none is issued.

An [agent platform](agents.md#agent-platforms) that this realm registers can
now have its keys found from the issuer's metadata, require its assertions to
name the agent's key or need none, and have rules that say which scopes a
claim such as `roles` allows. A registration that uses none of these works as
it did. A refused workload grant has an `error_uri` that says who has to act.
See [Agents from an outside platform](agent-tokens.md#agents-from-an-outside-platform).
