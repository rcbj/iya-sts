---
title: "Delegating to an agent takes no technical values"
kind: changed
issue: 3322
---

In the user portal, a person picks an agent by its name, checks what it may
do in the words of the applications, and chooses for how long. The form is
filled from what the administrators of the realm have configured, and says of
each operation whether the agent does it without asking. The form that takes
ids, scopes and addresses is still there, folded. A delegation's page says
what it allows, where, and which agents it may be passed to, in words, with
the technical values folded.

`GET /account-api/agent-delegations` answers `agents` and, for the agent named
by `agent`, `offer`. `audiences` may be left out of a grant.
