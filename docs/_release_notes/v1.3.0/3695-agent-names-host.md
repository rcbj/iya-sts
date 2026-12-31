---
title: An agent names the host it runs on, and acts as the host's application
kind: added
issue: 3695
---
An agent now names the agent hosts it runs on, as `host` on
`POST /admin-api/agents/create` and `update`, on the console's agent form, and
in SCIM's agent extension. An agent that names a host and has no OAuth client
of its own acts as the host's application, at every door that asks which agent
a client is. Set the application on the host, and leave the agent's own OAuth
client out unless the agent needs an application of its own.

The one agent on a host is that host's client. Where several agents act as one
host's application, each proves which it is with a JWT-SVID. An agent with an
OAuth client of its own uses that application on the host it names, so agents
on one host can have different delegated permissions. A client of its own that
is suspended or revoked never falls back to the host's application.

Naming a host is judged as binding the host's application to the agent, and
pointing a host at another application while agents act as it is judged the
same way for each of them.

**After upgrading:** nothing changes for an agent stored before this. It names
no host, and it is on the host its own client's application is named by.
