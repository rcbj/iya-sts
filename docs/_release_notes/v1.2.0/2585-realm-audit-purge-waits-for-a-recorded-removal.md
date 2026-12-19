---
title: "A realm's audit log is purged only thirty days after a removal the database recorded"
kind: security
issue: 2585
pr: 2592
backport: "none — the feature is new in 1.2.0"
---
Whoever held the service's own database credential could erase a live
realm's audit rows older than thirty days: the function that purges a
removed realm's rows believed `sts_realms`, which that credential may write,
so marking the realm retiring, or deleting its row, was enough. The purge
now waits for `sts_audit_realm_gone`, a table a trigger on `sts_realms`
writes with the server's clock and the service's role may only read, and
deletes nothing until the realm has been gone for thirty days. An
administrator's realm removal works as before, a month later.

Two other ways round the floor are closed. On PostgreSQL the audit
functions now search `pg_temp` last, so a temporary table the service's
role creates cannot stand in for a table they read. On MariaDB the
procedures read `SYSDATE()`, where `UNIX_TIMESTAMP()` read the session's
`timestamp`, which any account may set.

Run `postgres/upgrade-1.1.0.sql` (or `mariadb/upgrade-1.1.0.sql`, or
`schema.sql`) again as the table owner to take the change; until then
`/admin/mode` reports `audit-retention-floor` as not met
(`STS-AUDIT-0024`). A realm removed before that run keeps its audit rows
until the table owner deletes them. See
[PostgreSQL schema](postgres-schema.md).
