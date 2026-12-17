---
title: "realm, settings and directory changes are written to PostgreSQL in one transaction"
kind: fixed
issue: 1590
---

When one operation changed a realm, a setting and directory entries, the
three were written to PostgreSQL as separate transactions. A failure
between them could leave part of the operation stored and the rest waiting
to be retried. On PostgreSQL with the native statements (the default
`persistence.sqlDialect`) they are now written in one transaction, so
either all of them are stored or none are, and a failed write is retried
whole. A row that the database can never accept still costs only that
row: the write then falls back to separate transactions and logs
STS-STORE-0205. MariaDB, `persistence.sqlDialect=portable` and cell
deployments write as before for now, and so does any deployment with
`persistence.atomicUnits` off.
Issued tokens and key material are still written in transactions of their
own.
