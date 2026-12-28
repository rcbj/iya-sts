---
title: "A tool call can wait for a person at a gateway"
kind: added
issue: 3328
---

An agent's tool call that a person has to approve can now wait for them, where
a gateway asks Iya-STS by [external authorization](external-authorization.md).
The person is asked, and the agent is told to send the same call again, with
the "input required" answer of MCP 2026-07-28. Approved, that call goes through
once. The gateway needs no setting for it.

It is off by default. Turn it on for a realm with `authzen.extAuthzHoldCalls`.
A client of an older version of MCP is refused as before. See
[A call that waits](external-authorization.md#a-call-that-waits).
