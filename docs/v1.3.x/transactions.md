---
title: Transaction replay protection
---

# Transaction replay protection

A transaction identifier is redeemed once for the whole installation. The
second presentation of the same identifier is refused, including a retry of
a call that already ran. This is not idempotency: the service does not
store the first answer and play it back.

The user portal, the admin console, the reports application, the sign-in
surface, the sign-out page and GNAP's interaction pages each have the same
doors on their own API. Each API marks its sensitive operations (see
*What is marked*), and each application asks for an identifier and sends
`Iya-Transaction-ID` on every call that API's index marks.

## What is marked

* **The account API**: the password change, security keys (enrol,
  rename, remove), second factors, signing keys, certificates, app
  passwords, Kerberos keytabs, delegation, consents and GNAP grants
  withdrawn, devices, hardware tokens, SSH certificates, OpenPGP keys,
  the answers to a sign-in request, a CIBA request, an access request and a
  device request, connected accounts and claim sources, the email address,
  issued credentials and published DIDs.
* **The management API**: setting, resetting and issuing a reset of a
  password, turning a person's second factors off or no longer requiring
  one, deleting a person, app passwords, a service account's rotation,
  console roles granted and revoked, every second-factor removal, signing
  key rotation (on demand and as compromised), the key-encryption key's
  rotation, removing a realm, deleting an application and every change to
  its client secrets (including revealing one), deleting a federation
  relationship or a truststore, krbtgt rotation, role members added and
  removed, a role deleted, and grants revoked.
* **The reports API**: a definition created, replaced, deleted or shared,
  and a job queued or cancelled.
* **The sign-in API**: the password, every second-factor answer, the
  passkey sign-in and step, an authenticator app's enrolment, the role
  choice, the emailed code, the password change, the consent answer, and
  sign-out (`signOut`, `chooseSignOutAccount`).
* **GNAP's interaction**: entering a user code and answering an approval.

Each API's index (`GET /account-api`, `GET /admin-api`, `GET /report-api`,
`GET /authn-api`, `GET /gnap-api`) says which, and the OpenAPI documents
declare `Iya-Transaction-ID` on each.

## How strictly a realm enforces it

`transactions.enforce`, per realm: `on`, `warn` or `off`.

* `on`: a marked call without an identifier is refused with `400`
  `transaction_required`. This is the default of a new install in
  product mode.
* `warn`: a marked call without an identifier runs, and the audit log
  records `transaction.missing` (`STS-TXN-0027`) naming the operation. An
  identifier that IS sent is held to every rule below, so a replay is
  still refused. This is the default in development mode, and a store
  upgraded from 1.1.x keeps this value.
* `off`: no identifier is asked for or redeemed.

A new product install starts at `on`. This service's own pages (the
console, the user portal, the reports application, the sign-in and
sign-out pages and GNAP's interaction pages) always send an identifier,
so they work unchanged. A script that calls a marked operation must
create an identifier first and send it (*Creating an identifier*,
below), or the realm must be set to `warn`. A script with a
client-credentials token can create one too.

Development mode starts at `warn`. A development store, the memory store
above all, is always a new one, and it is where scripts, test suites and
integrations call the marked operations without an identifier; under
`warn` they keep working, and the audit log names each one. Set the realm
to `on` to try a script against what product will ask of it.

An upgraded store keeps `warn`. The marks landed in 1.2.0 on operations
that 1.1.x scripts and integrations already call without an identifier,
and `on` would turn each of those calls into a `400` the day the service
is upgraded. So `postgres/upgrade-1.1.0.sql` and
`mariadb/upgrade-1.1.0.sql` store `warn` for the default realm, which
every realm falls back to, unless a value is already stored. To finish
the move, search the audit log for `transaction.missing`, fix those
callers, and then set the realm to `on`:

```
POST /admin-api/config/set
{ "key": "transactions.enforce", "value": "on" }
```

A value stored for the default realm takes precedence over
`STS_TRANSACTIONS_ENFORCE`, so on an upgraded store change it there
rather than in the environment.

A refusal for an identifier has the shape of the API's other refusals,
whatever its status: `{ "ok": false, "errors": [...], "error": "..." }`
on the management, account and sign-in APIs, and
`{ "error": "...", "error_description": "..." }` on the reports API. Read
`error` to tell them apart (`transaction_required`, `transaction_replay`,
`transaction_expired` and so on).

The OpenAPI documents declare `Iya-Transaction-ID` as optional
(`required: false`), because `warn` and `off` exist and an upgraded store
runs `warn`. Its description says it is required when
`transactions.enforce` is `on`.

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

A program's token has no sign-on session: an application's
client-credentials token, or a service account's. On the management API
it creates an identifier with `POST /admin-api/transactions` and the same
body, and the identifier is bound to that access token instead (#2761).
Only that token can redeem it, so create it with the token that will make
the call. A person's token is always bound to its sign-on session.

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
it. The registry stores that session id, resolved from the token's `jti`
(on the sign-in API, the sign-out and GNAP's interaction, the session the
browser's cookie names).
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

Two probes exist so a client can check how it handles an identifier
without changing anything: `POST /account-api/transactions/probe` (`api`) and
`POST /account-api/transactions/probe-navigation` (`navigation`). Each
returns `{ "ok": true }` and writes nothing except the registry. A safe
method never redeems one.

The account index (`GET /account-api`) adds `transaction` on every
operation. It is `{ "type": "api" }` or `{ "type": "navigation" }` when
the operation redeems an identifier, and `null` otherwise. That is the
only change to an existing operation's index row.

## What a database already running has to do

The registry is the table `sts_transactions`, in `postgres/schema.sql` and
`mariadb/schema.sql`. The schema version stays 34. On a store upgraded from
1.1.x, `postgres/upgrade-1.1.0.sql` and `mariadb/upgrade-1.1.0.sql` create
the table and its five indexes (#2482); each statement is
`IF NOT EXISTS`, so running the script again, or on a store a 1.2.0
process already gave the table, changes nothing. A process whose database
role may create tables adds whatever is missing at start as well. Until the
table exists, a protected operation fails closed.

## How full the registry may get

`transactions.maxLive` (100000) is how many LIVE rows each trust realm may
hold. A live row is an identifier still issued and inside its lifetime, or
one redeemed whose call has not finished. A completed, failed or unknown
row is not live, and nor is an issued one past its lifetime, whether or
not a sweep has reached it. A create past the cap is refused with `503`,
`Retry-After` and `transaction_unavailable` (`STS-TXN-0002`) in that realm
only; another realm is not affected. The count reads that realm's live rows
through an index and stops at the cap, so a create never reads the
settled history or the tombstones.

The cap is one value for every realm rather than a realm setting: a realm
that could raise its own cap could take the database from the others.
Creates racing at the edge may each pass the count, so a realm can briefly
hold the cap plus the creates in flight at that moment. The per-person
create budget (`transactions.createsPerSubject`) is the bound on abuse.

`transactions.maxTombstones` (5000000) is how many tombstones are kept. The
daily `transactions.purge-tombstone` sweep deletes those past
`transactions.tombstoneRetentionS` and then the oldest beyond the cap. A
full tombstone count never refuses a create. An identifier whose tombstone
is gone is still refused, as `transaction_unknown` rather than
`transaction_replay`.

## A call that never finishes

The outcome of a redemption is written when its response finishes:
`COMPLETED` for a 2xx and `FAILED` otherwise. When the connection closes
first, because the client went away or a proxy cut it, the outcome is
written as `UNKNOWN` at once. The operation may still have run, so the
status handle says it is not known rather than that it failed. The
identifier stays used in every case.

A redemption whose outcome could not be written at all, for example
because the process stopped, stays `PENDING` until the
`transactions.retire-pending` job (every five minutes) finds it older than
`transactions.pendingRetireS` (900 seconds) and records `UNKNOWN`.

## The sweeps and the audit log

Four jobs run on the scheduler, each on one node of a cluster:
`transactions.expire` (every minute), `transactions.purge-body` (every ten
minutes), `transactions.retire-pending` (every five minutes) and
`transactions.purge-tombstone` (daily). They are listed on Monitoring →
**Scheduler**. Bodies are kept for `transactions.bodyRetentionS` (24 hours)
and then replaced by a hash tombstone. Nine of the ten settings are
process-wide; `transactions.enforce` is per realm.
[Every setting](configuration.md#transactions) lists them.

The audit log records `transaction.unknown` when a call presents an
identifier the registry holds no row for: mistyped, guessed, or purged
long ago. `transaction.unavailable` is kept for the registry itself being
unreachable, so an alarm on it means an outage.

When an operation that redeemed an identifier fails, the operation records
its own row under its own error code, and the registry records
`transaction.failed` for the identifier. That second row carries no error
code, so a count by code counts the failure once. The operation's code is
in its `detail.operationErrorCode`, and the status it answered in
`detail.status`. Its outcome is `refused` when the operation answered 4xx,
and `error` otherwise.

## The admin console

`POST /admin-api/transactions`, `POST /admin-api/transactions/status`,
`POST /admin-api/transactions/revoke`, `POST /admin-api/transactions/probe`
and `POST /admin-api/transactions/probe-navigation` are the same five
doors on the management API. Create, revoke and the probes need
`admin:write`. Status needs `admin:read`. The management gate refuses a
token that lacks that scope before any identifier is created. Any other
action under `POST /admin-api/transactions/` is refused `400` with the four
named, as on every action resource of the management API.

`GET /admin-api` and `GET /admin-api/console/operations` both carry
`transaction` on every operation, set on the marked ones (see *What is
marked*) and the two probes. The console calls the API and asks for an
identifier for every call that index marks. An act held for a second
administrator (two-person approval) is answered `202` before the identifier
is redeemed, so the identifier stays issued.

## The reports application

`POST /report-api/transactions`, `POST /report-api/transactions/status`,
`POST /report-api/transactions/revoke`, `POST /report-api/transactions/probe`
and `POST /report-api/transactions/probe-navigation` are the same five
doors. Create, revoke and the probes take the report token
(`report:use` or `report:admin`). Status is a read (`report:read`).

`GET /report-api` lists `operations`, and each row carries `transaction`.
It is set on the marked definition and job writes and the two probes. The
reports application asks for an identifier for every call that index
marks.

## The sign-in surface

`POST /authn-api/transactions`, `POST /authn-api/transactions/status`,
`POST /authn-api/transactions/revoke`, `POST /authn-api/transactions/probe`
and `POST /authn-api/transactions/probe-navigation` are the same five
doors. They take the sign-in cookie and the page's CSRF token. They do
not take an access token of their own.

The sign-in screens present no access token, so an identifier here is
bound to the browser's sign-on session: the session the `sts_session`
cookie names, after the CSRF token proved the page is this service's. A
browser not signed in yet has a session too, and its identifiers are bound
to it. Another browser, even one signed in as the same person, cannot
redeem it. The create budget is counted per browser session.

A marked act redeems its identifier after the CSRF binding and the body
are accepted, so a refused page or a malformed body does not use it up.
`GET /authn-api` carries `transaction` on every operation, and the sign-in
surface asks for an identifier for every call it marks.

## Sign-out

The sign-out page reads `GET /authn-api` and uses the sign-in API's doors.
`POST /authn-api/logout` and `POST /authn-api/logout/accounts` are marked,
bound to the browser's session like any sign-in act. A sign-out the network
dropped can be asked about through the status handle, and a second submit
of one sign-out is refused as a replay.

## GNAP interaction

`POST /gnap-api/transactions`, `POST /gnap-api/transactions/status`,
`POST /gnap-api/transactions/revoke`, `POST /gnap-api/transactions/probe`
and `POST /gnap-api/transactions/probe-navigation` are the same five
doors. They take the interaction cookie and the page's CSRF token. They
do not take an access token of their own.

An identifier here is bound to the resource owner's sign-on session, read
from the `sts_session` cookie after the CSRF binding, as on the sign-in
API. `enterUserCode` and `answerApproval` are marked. Each redeems its
identifier after the binding and the body are accepted. An approval
redeems it before the decision is claimed, so a second submit of one answer
is refused as a replay.

`GET /gnap-api` stays hand-built. It carries `transaction` on every
operation, set on the two acts and the probes. The interaction pages
ask for an identifier for every call it marks. The OpenAPI file
for these doors is generated and is not the interaction index.

## What does not change

Under `warn`, the development default and an upgraded store's value, no
write that worked before 1.2.0 needs the header. Sending the header to an operation
that does not declare it is refused as an undeclared header, the same
400 as any other custom header. Protocol replay, such as an assertion
used once, is a separate register. The schema version stays 34. No new
scope is added for these doors.
