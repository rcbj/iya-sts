---
title: An agent host can set operation classes of its own, over the realm's
kind: added
issue: 3584
---
An agent host can name operation classes of its own, in the
`operation=class` form of `agents.operationClasses`. For the agents on that
host, each entry replaces the realm's class of that operation, and an
operation the host does not name keeps the realm's class. Where the agents of
a delegation chain run on different hosts, the operation is looked up on the
host of every agent of the stored chain, and in the realm's setting for an
agent on no host, and the strictest class counts: if any of them says a person
must approve, a person approves, and a host lower in the chain cannot relax
one above it.

A host's classes are an agent's own layer only where the agent holds an
active OAuth client credential on that host, and only for the agents that
held the host's clients when a Security Administrator set the classes. Every
other host the request involves, such as the host a policy enforcement point
names or the host of a revoked credential, can only make an operation
stricter.

Every check that reads an operation's class asks the same layers: the approval
an operation needs, the scopes a token keeps, a token for one approved
transaction, AuthZEN and external authorization, token exchange, and the
operations the user portal offers.

`POST /admin-api/agent-hosts/create` and `update` take `operationClasses`, and
the host's page in the console has a form for them. Only a Security
Administrator names or changes them, or points a host that has them at another
application, and an operator never does (`STS-AGENT-1012`); a list that is not
`operation=class` is refused (`STS-AGENT-1010`), and a host whose stored
classes cannot be read refuses its agents (`STS-AGENT-1011`). Under two-person
approval, a host created with classes waits for a second administrator, as
does a change to its classes, pointing it elsewhere, or sending its classes
again so they reach another agent. The description of
`agents.operationClasses`, on the console and in [*Every
setting*](configuration.md#every-setting), says a host can override it.

**After upgrading:** nothing changes until a host names classes. A host made
before this names none, and its agents keep the realm's classes.

**During a rolling upgrade:** do not change a host's operation classes,
application or client id while nodes of the earlier release and of this one
run together. A host's classes, application, client id and the agents its
classes reach are now merged between nodes as one unit with one write count,
but a node of the earlier release counts only the field it wrote, so two
changes made at once can tie and be settled by their values. When two nodes
change them at once, one change is kept whole, the other is dropped, and an
`agent.host.updated` audit row by the actor `cluster` records both.
