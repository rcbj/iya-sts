---
title: "A client that is not an agent can exchange a token whose act chain names one"
kind: behaviour-change
issue: 3028
---

A token exchange by a registered client that is not an agent, and that
names no execution session, is issued as today's delegation. The `act`
chain on the subject token stays the chain an earlier grant nested. The
exchange is not refused because that chain names an agent. An exchange
that names an agent, or a session, is still asked, and a chain presented
as the grant with no agent outside it is still refused.

**After the upgrade, a client that is not an agent receives a token for
that exchange where it used to be refused.** An agent's own client is
unchanged.
