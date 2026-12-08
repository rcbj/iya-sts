---
title: "Sensitive operations redeem a transaction identifier, and the sign-in pages can use one"
kind: security
issue: 2491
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

  `docs/v1.2.0/transactions.md`, *What is marked*, lists them. The
  portal, the console, the reports application, the sign-in screens, the
  sign-out page and the GNAP pages obtain and send an identifier for every
  marked call.
- **The cookie surfaces work.** The sign-in API, the sign-out and GNAP's
  interaction pages present no access token, so creating an identifier there
  was always refused. An identifier there is now bound to the browser's
  sign-on session, read from its cookie after the CSRF check. Each browser
  session has its own create budget.
- **Existing callers keep working.** A new per-realm setting,
  `transactions.enforce` (`on`, `warn`, `off`), decides what a marked call
  without `Iya-Transaction-ID` does. The default is `warn`: the call runs,
  and the audit log records `transaction.missing` (`STS-TXN-0027`). A
  script written before 1.2.0 therefore keeps working, and its owner can
  find it in the audit log before the realm is set to `on`. An identifier
  that is sent is always held to every rule, so a replay is refused under
  `warn` too. The OpenAPI documents declare the header as optional, and its
  description says it is required only when `transactions.enforce` is `on`.
