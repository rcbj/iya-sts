---
title: "An Agent Supervisor stops, releases and reviews agents in the user portal"
kind: added
issue: 3271
---

A realm can name a directory group whose members supervise its agents, with
`roles.agentSupervisorGroup`. They work in the user portal, on **Agent
supervision**, and have no access to the admin console. They see what waits
for somebody, suspend and resume an agent or a delegation, put an agent in
quarantine and release it, place and lift a hold, and do the periodic review.
The access-control policy decides each act, and nobody lifts a restriction on
what is their own.

Supervisors are told of holds, of quarantine and of overdue reviews in place
of the administrators. Where a realm has no supervisor, the administrators are
told as before.

The setting is empty, so nothing changes until an administrator names a group.
See [The Agent Supervisor](agent-governance.md#the-agent-supervisor).
