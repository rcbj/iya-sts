---
title: "A request's rows in one save stand or fall together"
kind: behaviour-change
issue: 2454
pr: 2455
---

When the database can never store one value a request wrote — a value too
long, a NUL, a number out of range, a value that cannot be serialised — none
of that request's rows in the same save are written, and what this process
holds in memory for them is put back to the value before the request.

The request is still a permanent failure, with no `Retry-After`: HTTP `500`
and `{"error": "server_error"}`, LDAP `unwillingToPerform` (53), Kerberos
`KRB_ERR_GENERIC` (60). The log names the request and the store and realm
(`STS-STORE-0183`). Correct the value and send the request again. Another
request writing at the same moment still commits.

This covers one save, not the whole request. A request that waits between
its writes may be split across saves, and an earlier save's rows stay
stored; so do they after a crash or a worker's death. A transient failure is
retried and answered `503`, not refused. The audit log and outbound side
effects (mail, events, calls to other systems) are not undone. A write no
request is waiting for, such as a scheduled job, still stores everything but
the bad value. Making a whole request one database transaction is #1590. See
[With a database store, a write is answered only after it has committed](persistence.md#with-postgres-a-write-is-answered-only-after-it-has-committed).
