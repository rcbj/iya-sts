---
title: Every agent host names an application
kind: behaviour-change
issue: 3521
---
An agent host now names the application it runs, by the application's
identifier, and a host can no longer be created or changed without one. The
host is found from the application: the OAuth client an agent uses belongs to
an application, and the host that names that application is the agent's.

`POST /admin-api/agent-hosts/create` and `update` take `application`. They
still take `clientId`, and a host given only a client id names the one
application that registers it; a client id that no application registers, or
that two do, is refused. An application belongs to one host. The console's
host pages choose the application with a search, and the answers carry
`application` beside `clientId`.

**After upgrading:** a host made before this keeps working by its client id.
Its next change names an application: the one that registers its client id,
where exactly one does, or the one the change names. A host whose client id no
application registers needs an application chosen before it can be changed.
