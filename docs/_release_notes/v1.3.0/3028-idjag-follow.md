---
title: "The Authorization servers page lists the realm's default server"
kind: changed
issue: 3028
pr: 3487
---

The Authorization servers page lists the realm's default authorization
server, at the unprefixed endpoints, even when no profile named `default`
is stored. Opening that row does not create a profile.

The realm's default authorization server is the identity provider: it
issues an identity assertion. A named Resource Authorization Server
redeems one.
