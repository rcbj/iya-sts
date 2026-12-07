---
title: "a request's stored changes stand or fall together"
kind: behaviour-change
issue: 2454
---

A request that changes several stored values now keeps all of them or none
of them. If the database can never store one value that request wrote — a
value too long, a NUL, a number out of range, a value that cannot be
serialised — none of that request's changes in the save are written. What
this process holds in memory is put back to the state before the request.

The request is still a permanent failure, with no `Retry-After`: HTTP `500`
and `{"error": "server_error"}`, LDAP `unwillingToPerform` (53), Kerberos
`KRB_ERR_GENERIC` (60). The log names the request and the store and realm
(`STS-STORE-0183`). Correct the value and send the request again. Another
request writing at the same moment still commits.

A write no request is waiting for, such as a scheduled job, is unchanged.
Only the value the database cannot store is left out, everything else in
that write is stored, and the bad value stays in this process's memory.

The audit log is not put back with the request. A part of the request the
database already stored is left stored. See
[With a database store, a write is answered only after it has committed](persistence.md#with-postgres-a-write-is-answered-only-after-it-has-committed).
