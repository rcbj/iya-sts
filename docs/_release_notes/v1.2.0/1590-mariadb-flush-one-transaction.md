---
title: "Realm, settings and directory changes are written to MariaDB in one transaction"
kind: fixed
issue: 1590
pr: 2912
---

On MariaDB, as on PostgreSQL, the realm, setting and directory changes of
one operation are now stored in one transaction: all of them, or none. A
deadlock or a lock wait timeout runs the whole transaction again, and
nothing is applied twice. Realm and setting rows are written in one fixed
order on both engines, so several nodes changing the same realms or
settings do not deadlock over them. A connection that the server kills
while a transaction is committing is now checked in the store, as a lost
connection already was.
