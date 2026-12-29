---
title: "An approval counts for the service behind a gateway"
kind: fixed
issue: 3028
---

When an agent's call goes through a gateway that exchanges the token, the
service behind it reads a token with its own audience and scopes. If that
service asked over AuthZEN whether the call was approved, sending the
transaction the token carries, Iya-STS answered that a person still had to
approve it. It now finds the approval by the transaction, and answers yes to it once. The
agent, the delegation and every member of the transaction must still be the
ones the person approved, and the token's session the one it was approved in or
the one the gateway's exchange went on to.
