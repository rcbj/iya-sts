---
title: "a value the database cannot hold fails the request that wrote it"
kind: behaviour-change
issue: 1590
---

With a database store, a value no column can hold (an out-of-range number,
a NUL character) is still dropped from its write so that the rest commits,
but the request that wrote it is now answered as failed: `503` with
`Retry-After`, or LDAP `unavailable` (52). Until 1.2.0 that request was
answered as a success. A write no request waits for, such as a scheduler
job's, is isolated as before. Nothing held in memory is rolled back. See
[Persistence](persistence.md#with-a-database-store-a-write-is-answered-only-after-it-has-committed).

Three operations now undo their first step when a later one fails (ASVS
5.0.0 2.3.3): an application imported from LDIF whose client secrets cannot
be written is deleted again; a person created as a service account who
cannot be made one is deleted again; and a realm created in product mode
whose administrator cannot be given a password is removed again.
