---
title: "A program can create a transaction identifier"
kind: fixed
issue: 2761
pr: 2764
---

A script that calls `/admin-api` with a client-credentials token can now
create a transaction identifier. Until now `POST /admin-api/transactions`
refused it with `transaction_forbidden`, because its token has no sign-on
session. With `transactions.enforce` on, the default of a new product
install, that script could call no marked operation at all.

A program's identifier is bound to the access token that created it. Only
that token can redeem it, once, for the one operation it names. A program
is an application's client-credentials token or a service account's.

See [Transaction replay protection](transactions.md).
