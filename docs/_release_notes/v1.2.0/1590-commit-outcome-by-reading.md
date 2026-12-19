---
title: "A write whose COMMIT lost its connection is checked before it is reported as failed"
kind: fixed
issue: 1590
pr: 2906
---

If the database connection dropped while a COMMIT was in progress, the
service used to treat the write as failed, even though the database may
already have stored it. It now checks: every transaction gets a number,
recorded with its change log rows in a new nullable column,
`sts_changes.txn` (schema version 35). After a lost COMMIT, the service
looks that number up on a new connection. If the row is there, the write
is treated as committed and logs STS-STORE-0207. If the row is not there
and the server process that ran the COMMIT has ended, the write failed and
is reported as before. If the outcome still cannot be determined, the
write is logged as in doubt (STS-STORE-0206) and written again, as any
failed write is.

Both `upgrade-1.1.0.sql` scripts add the column. The service also adds it
when it starts, if its database account is allowed to. On MariaDB this is
the first column the service adds to an existing table.
