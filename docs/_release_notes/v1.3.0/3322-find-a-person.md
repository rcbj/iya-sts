---
title: "People are found by typing, on the portal's agent pages"
kind: added
issue: 3322
---

The owner of an agent host adds an owner or an operator by typing part of a
username and choosing the person, and removes one with a button beside the
name. An Agent Supervisor finds the person a hold is for the same way. The
operation is `GET /account-api/agent-people`. The host's page no longer has text
boxes for the lists of owners, operators and roles.

The group that is asked when the person is not available is chosen from their
own groups, or found by typing part of its name
(`GET /account-api/agent-delegations/groups`). The form starts with the group
they named the last time.
