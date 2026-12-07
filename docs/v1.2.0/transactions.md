---
title: Transaction replay protection
---

# Transaction replay protection

A transaction identifier is redeemed once for the whole installation. The
second presentation of the same identifier is refused, including a retry of
a call that already ran. This is not idempotency: the service does not
store the first answer and play it back.

The user portal, the admin console, the reports application and the
sign-in surface each have the same doors on their own API. No existing
operation on any of them redeems an identifier. Each application sends
`Iya-Transaction-ID` only when that API's index says the operation
redeems one. Until an operation is marked, every call is the call it
was.

The binding rules below apply on every API. The registry stores the
operation id and not which API it belongs to, so each API's operation
ids are its own. An identifier created for one API's probe cannot be
redeemed on another API's probe.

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

## The admin console

`POST /admin-api/transactions`, `POST /admin-api/transactions/status`,
`POST /admin-api/transactions/revoke`, `POST /admin-api/transactions/probe`
and `POST /admin-api/transactions/probe-navigation` are the same five
doors on the management API. Create, revoke and the probes need
`admin:write`. Status needs `admin:read`. The management gate refuses a
token that lacks that scope before any identifier is created.

`GET /admin-api` and `GET /admin-api/console/operations` both carry
`transaction` on every operation. It is null except on the two probes.
There is no console page for these operations. The console calls the API,
and it sends the header only when that index marks the call.

## The reports application

`POST /report-api/transactions`, `POST /report-api/transactions/status`,
`POST /report-api/transactions/revoke`, `POST /report-api/transactions/probe`
and `POST /report-api/transactions/probe-navigation` are the same five
doors. Create, revoke and the probes take the report token
(`report:use` or `report:admin`). Status is a read (`report:read`).

`GET /report-api` lists `operations`, and each row carries `transaction`.
It is null except on the two probes. The reports application sends the
header only when that index marks the call.

## The sign-in surface

`POST /authn-api/transactions`, `POST /authn-api/transactions/status`,
`POST /authn-api/transactions/revoke`, `POST /authn-api/transactions/probe`
and `POST /authn-api/transactions/probe-navigation` are the same five
doors. They take the sign-in cookie and the page's CSRF token. They do
not take an access token of their own.

Create still stores the sign-on session resolved from a token's `jti`.
The sign-in screens do not present an access token, so a create from
those screens is refused: the operation cannot be started, and nothing
is written. The screens do not call the probes. A caller that does
present a token whose `jti` the token registry resolves can create one,
and can redeem it on that same session.

`GET /authn-api` carries `transaction` on every operation. It is null
except on the two probes. The sign-in surface sends the header only
when that index marks the call. No sign-in operation is marked, so a
sign-in request is unchanged.

## Sign-out

The sign-out page reads `GET /authn-api` and sends `Iya-Transaction-ID`
only when that index marks the call. It adds no door of its own.
`POST /authn-api/logout` and `POST /authn-api/logout/accounts` are not
marked. A sign-out the network drops still says nothing was signed out.

## GNAP interaction

`POST /gnap-api/transactions`, `POST /gnap-api/transactions/status`,
`POST /gnap-api/transactions/revoke`, `POST /gnap-api/transactions/probe`
and `POST /gnap-api/transactions/probe-navigation` are the same five
doors. They take the interaction cookie and the page's CSRF token. They
do not take an access token of their own.

Create still stores the sign-on session resolved from a token's `jti`.
The interaction pages do not present an access token, so a create from
those pages is refused and nothing is written. The pages do not call
the probes. `enterUserCode` and `answerApproval` are not marked.

`GET /gnap-api` stays hand-built. It carries `transaction` on every
operation. It is null except on the two probes. The interaction pages
send the header only when that index marks the call. The OpenAPI file
for these doors is generated and is not the interaction index.

## What does not change

No write that exists today requires the header. Sign-out and the
existing GNAP acts are not marked. Sending the header to an operation
that does not declare it is refused as an undeclared header, the same
400 as any other custom header. Protocol replay, such as an assertion
used once, is a separate register. The schema version stays 34. No new
scope, setting or error code is added for these doors.
