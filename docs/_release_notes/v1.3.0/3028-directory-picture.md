---
title: "The agent directory, drawn, and one link on each agent"
kind: fixed
issue: 3028
---

Directory → Agents links each agent's id once. The second link on that
cell went to the same page.

[Agents](agents.md#the-directory-objects) draws the directory objects
around one agent: the person, the agent, the delegation, the OAuth
client, the agent host, and a platform registration when the issuer is
outside the realm. The parts diagram names the agent host and
Dana, the Agent Supervisor, who can hold the agent. It says
that Alice keeps the tokens of her own sign-in. The agent's token, the
downstream delegation actor's and the tool's are not given to her.

An ID-JAG is spent once. Its `jti` is reserved in the used-assertion
history, which postgres shares across the cluster. A token response
spends it, and any other response releases it. The tool never sees the
assertion. A `tenant` claim is used only when that issuer's registration
says the issuer has several tenants.

[Downstream delegation actors](downstream-delegation-actors.md#one-application-for-each-party)
says why each party is one application: the assistant's sign-in and
its agent's client, the downstream delegation actor's audience, client and
AuthZEN caller, and the payroll service. A downstream delegation actor may
also be registered as an agent, and stays one application. MCP there is JSON-RPC: `tools/list` and `tools/call`, with
each tool's schema coming from the tool server.
