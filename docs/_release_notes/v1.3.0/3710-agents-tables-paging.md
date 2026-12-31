---
title: "Directory → Agents: shorter values in the delegations table, and every list pages"
kind: changed
issue: 3710
---
On **Directory → Agents → Delegations** the list shows the start of each
delegation id, agent id, person, sponsor and operation, with the whole value in
a tooltip, and the id is still the link to the delegation. The id column is a
little wider. The **Platforms** and **Risk** tabs now list a page at a time, as
the other tabs do, and so do the delegations passed on from one delegation, its
open sessions and the transactions waiting on it. `GET
/admin-api/agent-delegations?relationship=<id>` takes `onwardPage`,
`sessionsPage` and `waitingPage`, and `GET /admin-api/agent-risk` takes `page`
and `per`. A caller that asks for no page is answered as before, except that
what was passed on from a delegation carries `onwardPaging`. Nothing needs to
be configured.
