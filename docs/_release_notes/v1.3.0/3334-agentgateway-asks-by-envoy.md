---
title: "The agentgateway example asks by Envoy external authorization"
kind: changed
issue: 3334
---

The documented and tested way to put agentgateway in front of tools now uses
the external authorization it has built in. The gateway needs the address of
the realm and a certificate, and the rules for its tools are kept in the realm.
Its own token exchange works beside it. Where an agent must not see the tools it
may not call, the gateway asks about the list alone by AuthZEN.

A token that is bound to an agent's key is now held to it there: without a fresh
proof of the key, the call is refused.

[External authorization](external-authorization.md) refuses a tool it has no
rule for in the same words as one the policy refuses.
