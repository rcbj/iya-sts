---
title: "An approval counts for the service behind a downstream delegation actor"
kind: fixed
issue: 3028
---

When an agent's call goes through a downstream delegation actor that
exchanges the token, such as an MCP gateway, the
service behind it reads a token with its own audience and scopes. If that
service asked over AuthZEN whether the call was approved, sending the
transaction the token carries, Iya-STS answered that a person still had to
approve it. It now finds the approval by the transaction, for the service that
the actor's application lists in `appAllowedToDelegateTo`. The agent, the
delegation and every member of the transaction must be the ones the person
approved, and the token's session the one it was approved in or the one the
actor's exchange went on to.

The service is answered yes once for each approval. A no uses nothing up, and a
gateway's own question by external authorization leaves the service's yes to
it. A service should still carry out each `transaction_id` once.

To use this, list the service's application in `appAllowedToDelegateTo` on the
downstream delegation actor's application, if it is not there already.
