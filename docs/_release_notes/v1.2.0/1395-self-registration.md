---
title: "Realm self-registration"
kind: added
issue: 1395
---

A realm can let a person create their own account. Every self-service
switch starts off, including in a realm that already exists. Turning
`selfService.enabled` on does not turn the others on.

Native registration is a password and the name fields the directory
requires. Social registration starts at a relationship an administrator
marked for it, and finishes on that relationship's existing callback.
The new account is not an administrator. A matching email does not join
an existing account and does not prove that the person owns it.

Until an administrator approves, or until mail is verified when that
gate is on, the account cannot sign in. The block is the registration
status. It is not the disabled-account flag.

An administrator lists pending people, approves or rejects them, and
revokes a linked provider subject at Directory → Registration, including
after the master switch is turned off. The same acts are on
`/admin-api/registration`. A person who is already signed in manages
profile, linked identities, sessions and deletion through
`/account-api/self-service` when that door's switch is on.

Reverting this change while people are still pending or inactive lets
those people sign in, because the previous code does not read the
registration status. Reject or delete those people first, then revert.
