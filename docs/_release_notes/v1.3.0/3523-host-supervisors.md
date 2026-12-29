---
title: An agent host names its own Agent Supervisors
kind: added
issue: 3523
---
An agent host can name Agent Supervisors of its own, people or groups, and
for the agents of that host they take the place of the realm's
(`roles.agentSupervisorGroup`). A host that names none keeps the realm's. A
person supervises an agent when they supervise any of its hosts, and an agent
on no host is the realm's.

`POST /admin-api/agent-hosts/create` and `update` take `supervisors`, and the
console's host pages choose them with a search. The portal shows a host
supervisor the agents, delegations and holds of their hosts alone, and the
realm's supervisors no longer see or act on an agent whose hosts all name
their own. Notices of an agent or a hold go to its hosts' supervisors. An
owner or an operator of a host cannot be one of its supervisors
(`STS-AGENT-0927`), and the portal shows the supervisors to owners and
operators without letting them change them (`STS-AGENT-0928`). Under
two-person approval a change of who supervises a host waits for a second
administrator. The description of `roles.agentSupervisorGroup`, on the
console and in [*Every setting*](configuration.md#every-setting), and that of
the AGENT_SUPERVISOR role say where a host names its own.

**After upgrading:** nothing changes until a host names supervisors. A host
made before this names none, and its agents stay with the realm's supervisors.
