---
title: "Key rows and minted rows are written in the flush's one transaction"
kind: changed
issue: 1590
pr: 2928
---

On PostgreSQL and MariaDB, the `sts_keys` rows a process has waiting (signing
keys, data keys and certificate authorities) are now written together in one
transaction, in realm order, instead of one transaction per row. A flush that
writes realms, settings or directory entries also carries the waiting key rows
and the minted rows (sessions, tokens, codes) in its own transaction, so one
operation's writes commit together or not at all (ASVS 5.0.0 2.3.3).

Under a certificate-authority rebuild, key rows used half as many transactions
and round trips as before, and they never hold more than one pooled
connection. The limit of 2026-11-10 on how many key-row transactions may run at
once is removed, because key rows no longer need one. Nothing is configured,
and `persistence.atomicUnits` off still writes each part separately.
