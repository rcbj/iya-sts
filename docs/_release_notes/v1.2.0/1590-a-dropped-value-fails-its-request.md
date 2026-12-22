---
title: "A value the database cannot hold fails the request that wrote it"
kind: behaviour-change
issue: 1590
pr: 2415
---

With a database store, a value no column can hold (an out-of-range number,
a NUL character) or that cannot be serialised is still dropped from its write
so that the rest commits, but the request that wrote it is now answered as a
permanent failure: HTTP `500` `server_error` with no `Retry-After`, LDAP
`unwillingToPerform` (53), or Kerberos `KRB_ERR_GENERIC` (60). Until 1.2.0
that request was answered as a success. Only that request is refused: another
request writing at the same moment, and a write no request waits for (a
scheduler job's), are not. Nothing held in memory is rolled back. See
[Persistence](persistence.md#with-a-database-store-a-write-is-answered-only-after-it-has-committed).

Three operations now undo their first step when a later one fails (ASVS
5.0.0 2.3.3): an application imported from LDIF whose client secrets cannot
be written is deleted again; a person created as a service account who
cannot be made one is deleted again; and a realm created in product mode
whose administrator cannot be created or given a password is removed again.
