---
title: "Realm self-registration"
kind: added
issue: 1395
pr: 2754
---

A realm can let a person create their own account. Every self-service
switch starts off, including in a realm that already exists. Turning
`selfService.enabled` on does not turn the others on.

Native registration is email first. The person gives an address
(`POST /authn-api/register/start`), and every address gets the same
"check your mail" answer: a free one is mailed a single-use link, a held
one's owner a notice. The link opens a page where the person chooses a
username and a password (`POST /authn-api/register/native`), and the
account is created with that address verified. Until then nothing is in
the directory; the pending sign-up keeps only the link token's hash, the
address and an expiry, and the link is spent once across every node.
Native registration needs a mail provider: it cannot be turned on in a
realm without one, and is refused if mail is removed later. Social
registration does not need mail. Social registration starts at a relationship an administrator
marked for it, and finishes on that relationship's existing callback;
there is no anonymous JSON finish. The new account is not an
administrator. A matching email does not join an existing account and
does not prove that the person owns it.

A field given as a
list, an empty value, or an attribute nobody may set is refused rather
than dropped. Reserved usernames and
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
lock first, verifying an address takes the same lock at every door, and
enabling such an account by any door, SCIM and LDAP included, cancels its
deletion. A realm admits at most `selfService.maxSignupsPerHour` (500 by default)
native sign-ups in any sixty minutes, and one client at most
`selfService.maxSignupsPerHourPerClient` (10), a rolling window every
node counts together, and every step 1 counts against both whatever the
address; asking again never invalidates a
link already mailed. A social registration whose verification link was
lost can ask for a new one at `POST /authn-api/register/resend`, which
answers the same 202 for any address. A realm holds at most `selfService.maxPendingRegistrations`
(200 by default) self-registered accounts nobody has activated; past it a
registration that would add one is refused, and an administrator's own
create is not affected. After the upgrade, a one-time scheduler job
(`persistence.username-fold-key-backfill`) indexes the people already in
the directory so that the lookalike check finds them on a postgres store.

An administrator lists pending people, approves or rejects them, and
revokes a linked provider subject at Directory → Registration, including
after the master switch is turned off. The same acts are on
`/admin-api/registration`. A person who is already signed in manages
profile, linked identities, sessions and deletion through
`/account-api/self-service` when that door's switch is on.

Reverting this change while people are still pending or inactive lets
those people sign in, because the previous code does not read the
registration status. Reject or delete those people first, then revert.
