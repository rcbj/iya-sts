---
title: "The local database counts as an audit export target"
kind: changed
issue: 2572
pr: 2575
---
The audit log this service keeps in its own database counts as an audit
export target, and the new setting `auditExport.localDatabase`
(`AUDIT_EXPORT_LOCAL_DATABASE`) is on by default. A product install with
no audit export destination starts and reports no gap, as it did in
1.1.x, and `GET /admin-api/audit-export` answers `localDatabase` and
`localDatabaseKept`. Only a PostgreSQL or MariaDB store keeps that log
across a restart: on an `ldif` or `memory` store it is held in memory, and
still counts. Set the setting to `false` to require a destination outside
the service, as #2510 did; `auditExport.allowNone` is unchanged. See
[When there is no destination](audit-export.md#when-there-is-no-destination).
