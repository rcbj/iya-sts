---
title: Transaction replay protection
---

# Transaction replay protection

A transaction identifier is redeemed once for the whole installation. The
second presentation of the same identifier is refused, including a retry of
a call that already ran. This is not idempotency: the service does not
store the first answer and play it back.

The user portal and `/account-api` are the surfaces that use it. No
existing account operation redeems an identifier. The portal sends
`Iya-Transaction-ID` only when the account index says that operation
redeems one. Until an operation is marked, every portal call is the call
it was.

## Creating an identifier

`POST /account-api/transactions` with the person's token:

```json
{ "operation": "postTransactionsProbe", "type": "api" }
```

`operation` is the account operation the identifier will be redeemed on.
`type` is `api` or `navigation`, and it has to match that operation. The
answer carries `transactionId` and `statusHandle` once. Both are secrets.
The registry stores only their hashes.

The token needs the scope that operation already requires. For an account
operation that is `account:manage`. A token that only has `account:read`
receives `403` and `WWW-Authenticate: DPoP error="insufficient_scope"`.
The portal can then ask for the scope and create again. No new scope is
added.

`POST /account-api/transactions/status` with `{ "statusHandle": "..." }`
says whether the identifier is still issued, redeemed, completed, failed
or unknown. `POST /account-api/transactions/revoke` with the same body
retires an identifier that has not been redeemed. Both answer only for
the subject, client and realm the identifier was created for.

## Redeeming it

The protected call sends the identifier in `Iya-Transaction-ID`. A missing
or malformed identifier is refused before the operation runs. A second
use, a use after expiry, a use after revoke, and a use for a different
operation are refused as well. The winning call answers
`Iya-Redemption-ID`, which names that one redemption.

The identifier is bound to the sign-on session of the token that created
it. The registry stores that session id, resolved from the token's `jti`.
A redeeming token has to resolve to the same session. A later access
token issued on that session matches. A token issued on another sign-on
session is refused with `transaction_context`, including a token for the
same person and the same client. The access token itself is not stored.

The identifier is bound to that one operation as well. Create stores the
operation it was asked for. A call to any other operation is refused and
does not use the identifier up. When that other operation is the same
kind, the refusal is `transaction_context`. When it is the other kind,
the refusal is `transaction_type`. The operation it was created for can
still redeem it, once, from the same sign-on session.

Two probes exist so a deployment can prove this without marking a real
operation: `POST /account-api/transactions/probe` (`api`) and
`POST /account-api/transactions/probe-navigation` (`navigation`). Each
returns `{ "ok": true }` and writes nothing except the registry. A safe
method never redeems one.

The account index (`GET /account-api`) adds `transaction` on every
operation. It is `{ "type": "api" }` or `{ "type": "navigation" }` when
the operation redeems an identifier, and `null` otherwise. That is the
only change to an existing operation's index row.

## What a database already running has to do

The registry is the table `sts_transactions`, in `postgres/schema.sql` and
`mariadb/schema.sql`. The schema version stays 34. There is no
`postgres/upgrade-*.sql` for it. On a database created before this table,
apply the `CREATE TABLE` and its indexes from `schema.sql`. Until that
table exists, a probe fails closed.

`mariadb/upgrade-1.1.0.sql` grants the application account access to the
table. That statement fails when the table is not there yet. Create the
table first, then grant.

The three sweeps (`transactions.expire`, `transactions.purge-body`,
`transactions.purge-tombstone`) run on the scheduler. A pending redemption
is not repaired by a sweep. Bodies are kept for
`transactions.bodyRetentionS` (24 hours) and then replaced by a hash
tombstone, which is kept for `transactions.tombstoneRetentionS` (366
days). The eight settings are process-wide. [Every setting](configuration.md#transactions)
lists them. A trust realm cannot override them: an identifier is one
identifier for every realm.

## What does not change

No account write that exists today requires the header. Sending the header
to an operation that does not declare it is refused as an undeclared
header, the same 400 as any other custom header. The admin API, the
report API and the admin and report applications do not create or redeem
identifiers. Protocol replay, such as an assertion used once, is a
separate register.
