---
title: "Sensitive operations redeem a transaction identifier, and the sign-in pages can use one"
kind: security
issue: 2491
pr: 2500
backport: "none — the feature is new in 1.2.0"
---

Transaction replay protection (#2447) now covers real operations. Until
this change only each API's two probes redeemed an identifier.

- **What is marked.** The sensitive operations are now marked on each API:
  - the portal's account API: passwords, keys, second factors,
    certificates, consents, devices, grants and the other account writes;
  - the management API: passwords, second factors, roles, signing keys
    and the key-encryption key, client secrets, deletions, grants;
  - the reports API: definition and job writes;
  - the sign-in API: every sign-in and second-factor answer, consent and
    sign-out;
  - GNAP's interaction: user code and approval.

  `docs/v1.2.x/transactions.md`, *What is marked*, lists them. The
  portal, the console, the reports application, the sign-in screens, the
  sign-out page and the GNAP pages obtain and send an identifier for every
  marked call.
- **The cookie surfaces work.** The sign-in API, the sign-out and GNAP's
  interaction pages present no access token, so creating an identifier there
  was always refused. An identifier there is now bound to the browser's
  sign-on session, read from its cookie after the CSRF check. Each browser
  session has its own create budget.
- **New product installs enforce; development and upgraded installs keep
  working.** A new
  per-realm setting, `transactions.enforce` (`on`, `warn`, `off`), decides
  what a marked call without `Iya-Transaction-ID` does.
  - `on` refuses the call with `400` `transaction_required`. It is the
    default of a new install in product mode. This service's own pages
    always send an identifier.
  - `warn` runs the call, and the audit log records `transaction.missing`
    (`STS-TXN-0027`). It is the default in development mode, where scripts
    and test suites call marked operations without an identifier. A store
    upgraded from 1.1.x keeps `warn`:
    `postgres/upgrade-1.1.0.sql` and `mariadb/upgrade-1.1.0.sql` store it
    for the default realm unless a value is already stored. A script
    written before 1.2.0 therefore keeps working, and its owner can find it
    in the audit log before the realm is set to `on`.
  - An identifier that is sent is always held to every rule, so a replay
    is refused under `warn` too.

  The OpenAPI documents declare the header as optional, because upgraded
  installs and `warn` exist. Its description says it is required when
  `transactions.enforce` is `on`, the default in product mode.
- **A refusal is never a 500.** A marked operation called without
  `Iya-Transaction-ID` under `on` is refused `400` `transaction_required`
  on every API. Before, an operation whose own `400` answer has a fixed
  shape (`POST /admin-api/users/delete`, for one) and every `/report-api`
  operation answered `500 server_error` instead, because the refusal did
  not fit that shape. A refusal for an identifier now always takes the
  operation's error shape, and on `/report-api` it is
  `{ "error", "error_description" }`, as that API's other refusals are.
