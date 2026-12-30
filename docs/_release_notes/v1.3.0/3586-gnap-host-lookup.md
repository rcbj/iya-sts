---
title: An agent that uses only GNAP is found on its host
kind: fixed
issue: 3586
---
An agent's host is found through any name its application goes by: an
OAuth client id it registers, the application's identifier, or its GNAP
instance identifier (`gnapInstanceId`). An agent that uses only GNAP, whose
credential names its application by the identifier, is on the host that
names that application, so a hold at that host stops it, the host's own
Agent Supervisors supervise it, and the hosts it was issued on are recorded.

An application's names are its own: a write that gives an application an
identifier, an instance identifier or a client id another application
already goes by is refused at every door (`STS-AGENT-1030`, or
`STS-AGENT-1031` when that cannot be read), and two such writes at once
cannot both succeed. A name two applications shared before puts the agent
on both hosts, as a client id two applications register does. On an
application whose host names Agent Supervisors of its own, adding or
removing an instance identifier or a client id, or renaming the identifier,
is a Security Administrator's act. So are deleting such an application, and
creating or importing one the host names. Under two-person approval each of
these is refused, not held, on the console and `/admin-api`
(`STS-AGENT-1047`) and over LDAP (`STS-AGENT-1032`), where another
administrator could decide it; the delete is refused too. To make one,
change the host first (take its Agent Supervisors and operation classes
away, or name another application on it), which a second administrator
approves, then make the change and give the host its rules back. An OpenID
Federation registration claims its client_id the same way
(`STS-AGENT-1033`). Two applications now rarely share an OAuth client id,
because the first is usually named by it.

An agent host's own operation classes count the same way: an agent of a GNAP
client takes them through the application's identifier, a host with classes
makes its application's names a Security Administrator's to change, and a
host the agent was issued on that a name has left, or whose application was
deleted, can still make an operation stricter for it, never laxer.

**Upgrading:** a realm that already holds two applications answering to one
name keeps working. Restoring it into a fresh realm, or moving it, refuses
the second import (`STS-AGENT-1030`). Before exporting, take the shared name
off one application of each pair, or give it a name of its own, then give
any agent whose credential used the old name the new one. Before an application's
identifier or instance identifier leaves it, and before the application is
deleted, the hosts those names were on are kept, so a hold there still
stops the agent afterwards; where that cannot be recorded, the change is
refused (`STS-AGENT-1006`). An entry below an application that already
carries an application's identifier, GNAP instance identifier or client id
is left as it is stored, and no such name can be written below an
application now (`STS-AGENT-1034`). A node still on the older version
accepts such a name until it is upgraded, so finish the upgrade of every
node before relying on the refusal.
