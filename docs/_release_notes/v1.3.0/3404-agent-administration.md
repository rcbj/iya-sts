---
title: "Agent administration is decided on what is true when it is recorded"
kind: security
issue: 3404
pr: 3416
backport: "none — the code is new in 1.3.0"
---
A steward's acts are confined to their own host. An approval is at least as
strong as the delegation asks for, when it is given and when it is used, and
the built-in agent policy decides that. Workload evidence and a completed
review are decided again on what holds when they are recorded. An owner of an
agent does not review it, whether the owner is a person, a group at any depth
or an application. `agents.accountablePerson` keeps the directory entry that
had the username when it was set. A directory that cannot be read is a
refusal, and nobody else is asked in the place of an approver.
[Agent governance](agent-governance.md) and
[agent approvals](agent-approvals.md) say how each counts.
