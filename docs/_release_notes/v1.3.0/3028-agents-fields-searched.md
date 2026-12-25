---
title: "The agent pages find what a field names"
kind: added
issue: 3028
---

On every page under **Directory → Agents**, a field that names an agent, a
person, a group, an application, a role, a delegation, a platform, a host, a
SPIFFE ID, a policy, an operation or a federation relationship now has the
console's search: type a part of the name, and choose from the results. That
is so for the filters of the lists, for a new agent, host or platform, and for
the forms that change one. Where a value may belong to another system, such as
the SPIFFE ID of another trust domain, it can still be typed. A field that
holds an id shows the name of what it is beside it. While the name
of a new agent, host or platform is typed, the ones that exist are shown.

Three operations of the management API answer the searches.
`GET /admin-api/agent-operations` is new and lists the operations the realm
classifies or forbids. `GET /admin-api/agent-delegations` takes `q`, the name
of an agent or a person or a part of it, and `GET /admin-api/agent-platforms`
takes `q`, `page` and `per`; without them it answers every platform, as before.
