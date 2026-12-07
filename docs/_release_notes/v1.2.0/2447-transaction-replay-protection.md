---
title: "Transaction replay protection on the user portal and the Account API"
kind: added
issue: 2447
---

The Account API can redeem a transaction identifier once for the whole
installation. The identifier is bound to the sign-on session of the token
that created it, and to the one operation it was created for. A token
from another sign-on session cannot redeem it, and neither can another
operation.
The user portal sends `Iya-Transaction-ID` only when the account index
says that operation redeems one. No existing account operation is marked,
so a portal call is unchanged until one is.

`GET /account-api` now includes `transaction` on every operation. It is
`null` except on the two probes, `POST /account-api/transactions/probe`
and `POST /account-api/transactions/probe-navigation`. Create, status and
revoke are `POST /account-api/transactions`, `.../status` and `.../revoke`.

The registry is the table `sts_transactions`. The schema version stays
34, and there is no PostgreSQL upgrade script. A database created from
an older `schema.sql` needs that table applied by its owner before a
probe can succeed. The eight `transactions.*` settings are process-wide.
See [Transaction replay protection](transactions.md).
