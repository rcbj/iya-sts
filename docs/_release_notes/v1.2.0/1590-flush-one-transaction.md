---
title: "realm, settings and directory changes are written to PostgreSQL in one transaction"
kind: fixed
issue: 1590
---

When one operation changed a realm, a setting and directory entries, the
three were written to PostgreSQL as separate transactions. A failure
between them could leave part of the operation stored and the rest waiting
to be retried. On PostgreSQL they are now written in one transaction, so
either all of them are stored or none are, and a failed write is retried
whole. A row that the database can never accept still costs only that
row: the write then falls back to separate transactions and logs
STS-STORE-0202. MariaDB and cell deployments write as before for now.
Issued tokens and key material are still written in transactions of their
own.
