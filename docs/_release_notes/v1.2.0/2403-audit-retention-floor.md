---
title: "No audit row younger than thirty days can be removed"
kind: security
issue: 2403
pr: 2409
backport: "none — the feature is new in 1.2.0"
---
The two database functions audit rows leave `sts_audit` through,
`sts_audit_retain` and `sts_audit_purge_realm` (procedures on MariaDB), now
delete only rows older than thirty days, whatever they are asked. The
service's own database role can write `sts_realms`, so it could otherwise
have marked a realm retiring to have its log purged, or cut a realm to its
newest 1000 rows. A removed realm's rows still go, as they reach that age.
The table therefore holds at least thirty days of events whatever
`audit.maxEvents` says; the audit page still shows `audit.maxEvents`.

**Upgrading.** `postgres/upgrade-1.1.0.sql` and `mariadb/upgrade-1.1.0.sql`
carry the new functions. A store already at schema version 33 takes them by
running its file again as the table owner; nothing else changes and no
schema version moves. See [PostgreSQL schema](postgres-schema.md).
