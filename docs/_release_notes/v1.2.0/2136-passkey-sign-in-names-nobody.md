---
title: "the passkey sign-in no longer tells who holds a passkey"
kind: security
issue: 2136
---

In product, typing a name with the sign-in screen's passwordless box used
to answer "There is no passkey registered for signing in to this account"
for a name with no passkey, and the passkey ceremony for one with a passkey,
so anybody could find out which accounts sign in with a passkey (ASVS 5.0.0
6.3.8). Every name now gets an assertion ceremony: a passkey holder's lists
their passkeys, and anybody else's lists credential ids derived from the
name that no authenticator holds, the same each time (WebAuthn Level 3
section 14.6.2). Whatever comes back for those is refused in the words a
holder's passkey that did not verify gets, "That passkey did not sign you
in. Try again, or sign in with your password.", and the audit log records
`STS-AUTHN-0206`. Nothing is enrolled at the sign-in screen in product, as
before.

The screen now leads with *Sign in with a passkey*, which needs no username,
and says *No passkey? Sign in with your password.* to everybody.

The passwordless step no longer offers a one-time code, a recovery code or
an emailed factor in the passkey's place, and refuses a code posted against
it (`STS-AUTHN-0638`). Each of those is a second factor; offered after a
passkey that stood in for the password, it signed the person in on the code
alone. A person who signs in with a password is offered them as before.
Development mode is unchanged: the passwordless box still registers a
passkey on first use there.
