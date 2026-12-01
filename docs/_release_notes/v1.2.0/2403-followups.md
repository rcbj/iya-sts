---
title: "a realm defined again on another node, and the audit floor on MariaDB"
kind: fixed
issue: 2403
---
A node that learned of a realm only after it had been removed and defined
again elsewhere kept the realm it held, with the earlier realm's sessions,
tokens and audit rows, and showed the new realm's administrators the earlier
realm's last thirty days of audit events. It now replaces the realm it holds,
deleting nothing from the store, whose rows are the new realm's.

On MariaDB the check that the audit procedures carry the thirty-day floor
could never succeed, because the service's account cannot read a procedure's
body. Each procedure now carries the comment `sts-audit-floor-ms=2592000000`,
which the account can read, and `/admin/mode` reports `audit-retention-floor`
on MariaDB too. A store that ran `mariadb/upgrade-1.1.0.sql` before this
change takes the comment by running the file again as the table owner. See
[PostgreSQL schema](postgres-schema.md).

The AWS environments now name the region's private DNS domain in
`pki.revocationInternalHosts`, where the suite's callback task serves the
revocation lists of the certificate authorities its jobs make.
