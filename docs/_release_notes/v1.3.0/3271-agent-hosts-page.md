---
title: "Agent hosts have a page in the console"
kind: added
issue: 3271
---

An agent whose host is not registered is issued nothing, and until now only
the management API could register one. **Directory → Agents → Hosts** lists the
hosts, says whether each reports, and registers, changes and removes them. One
host's page has the agents that run on it and its live sessions, each with a
button that ends it. The page of an agent names its host, or says that none is
registered and leads to the page that registers it, with the client filled in.

`GET /admin-api/agent-hosts` now answers a page of the hosts and takes `q`,
`page` and `per`. With `host`, it also answers that host's live sessions and
its agents. `GET /admin-api/agents?agent=` says in `hosts` where the agent runs.
On an outside platform's form, the sponsor is searched for.

See [Agent hosts](agents.md#agent-hosts).
