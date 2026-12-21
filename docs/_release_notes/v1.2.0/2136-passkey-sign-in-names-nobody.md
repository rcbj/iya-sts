---
title: "The passkey sign-in no longer tells who holds a passkey"
kind: security
issue: 2136
pr: 2331
backport: "1.1.x"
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

A registration or a wallet presentation given at that step instead is
refused the same way for everybody (a wallet with `STS-AUTHN-0640`: after
a passkey used alone it would have been the only factor, claimed as a
second). Some answers still differ: a holder who is disabled, must give a
second factor, or would be refused on risk or by the issuance policy is
told so, and with `aggregateDevices` off a holder of two passkeys is shown
a choice between them.

The screen now leads with *Sign in with a passkey*, which needs no username,
and says *No passkey? Sign in with your password.* to everybody.

The passwordless step no longer offers an authenticator-app code or an
emailed factor in the passkey's place, and refuses a one-time code posted
against it (`STS-AUTHN-0638`). Each of those is a second factor; offered
after a passkey that stood in for the password, it signed the person in on
the code alone while the session claimed a password and two factors. A
person who signs in with a password is offered them as before.

A recovery code is still offered there, on every passwordless step alike.
It signs in only a person who holds no password, on the code alone (`amr
["otp"]`, `acr "1"`), and the passkey policy's `recoveryAssurance` then
decides what follows, as for any recovery. A person with a password gives
the code after their password (`STS-AUTHN-0639` there, and nothing spent).
Development mode is unchanged: the passwordless box still registers a
passkey on first use there.
