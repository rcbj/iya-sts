---
title: "Find one session's audit rows"
kind: added
issue: 1332
pr: 2429
---

Every audit row recorded while a browser holds a sign-on session now names
that session's stable id, the OpenID Connect sid, in `detail.sessionId`.
The cookie handle is not recorded. The id is recorded whether or not
several accounts in one browser is on. A detail that already holds
twelve other values is left unchanged.

`/admin/audit` has a Session field, and `GET /admin-api/audit` takes
`session` as an exact match. The console's session list, and a person's
sessions and authentication history, link to that filtered view. The
portal's sign-ins page is unchanged: it lists risk assessments, and it is
not behind the console gate.

An audit export carries the same id as `session`, with the `{session}`
placeholder and a syslog `session` parameter. A shared error page shows
the sid beside the incident ID when the browser holds a session.
