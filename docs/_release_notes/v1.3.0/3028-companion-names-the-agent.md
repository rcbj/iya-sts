---
title: "The companion's tools ask about the agent when a gateway acts for it"
kind: fixed
issue: 3028
---

When a gateway exchanges an agent's token, the new token names the gateway
first in `act`, and the agent behind it. The companion's demonstration tools
(development only) took the first name and asked Iya-STS about the gateway.
They now ask about the agent that the token's `actor` claim names, when that
name is in the chain.
