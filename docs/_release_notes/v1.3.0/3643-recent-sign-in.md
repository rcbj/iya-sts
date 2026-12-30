---
title: "More acts ask for a recent sign-in"
kind: security
issue: 3643
pr: 3644
backport: "1.2.x, 1.1.x"
---
In product mode these ask for a sign-in within `account.recentAuthMinutes`.
For an administrator: linking a partner's account or a self-issued ID to a
person, changing their other sign-in names, giving them a certificate, a
certificate binding or a passkey, enabling an account, reinstating a credential,
and what lets an agent act. On the portal: naming who may act for you, granting
or resuming a delegation, proving or linking a device, sharing or approving
access, adding a pseudonym, and accepting or resuming an agent. Stopping
something on the portal is never asked. A program using `/admin-api` with its
own credentials is not asked.

**Before you upgrade**, look at any app that calls `/account-api` for a person:
these operations can answer `200` with `"ok": false` and a `stepUp`, and the app
then sends the person to sign in again. These answer `403` with the same
`stepUp`: granting or resuming a delegation, accepting to sponsor an agent,
resuming or restoring an agent or releasing it from quarantine, and confirming
an agent or a delegation in a review. A device app reads this at
`POST /account-api/devices/challenge` and `/proof`. On 1.1.x an administrator
is not asked for changes to roles, realms, certificate authorities or
applications.
