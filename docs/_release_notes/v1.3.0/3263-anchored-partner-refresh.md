---
title: "Refreshing a partner found through a federation"
kind: fixed
issue: 3263
backport: "1.2.x, 1.1.x"
---
With `fedRefreshTokens` on, a partner configured by its Trust Anchor was never
asked for a refresh, because the relationship holds no token address. The refresh
now goes where its Trust Chain says.
