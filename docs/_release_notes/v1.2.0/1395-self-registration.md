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
marked for it, and finishes on that relationship's existing callback;
there is no anonymous JSON finish. The new account is not an
administrator. A matching email does not join an existing account and
does not prove that the person owns it.

An address already held gets the answer a new one gets, nobody is
created, and its holder is sent a security notice. Reserved usernames and
their lookalikes are refused, and a person can set only the attributes
they assert about themselves, never a claim source such as `title` or
`employeeType`. Registrations claim their name and address on every node
before they check them. Every self-service operation asks for a recent
sign-in, and approving or rejecting a registration asks an administrator
for one. See [Self-registration](self-registration.md) for every setting
and the rest of the security behaviour.

Until an administrator approves, or until mail is verified when that
gate is on, the account cannot sign in at any door, and a status that
cannot be read refuses. The block is the registration status. It is not
the disabled-account flag. The jobs that delete an expired registration
or an account that asked to be deleted read the person again under a
lock first, and enabling such an account cancels its deletion.

An administrator lists pending people, approves or rejects them, and
revokes a linked provider subject at Directory → Registration, including
after the master switch is turned off. The same acts are on
`/admin-api/registration`. A person who is already signed in manages
profile, linked identities, sessions and deletion through
`/account-api/self-service` when that door's switch is on.

Reverting this change while people are still pending or inactive lets
those people sign in, because the previous code does not read the
registration status. Reject or delete those people first, then revert.
