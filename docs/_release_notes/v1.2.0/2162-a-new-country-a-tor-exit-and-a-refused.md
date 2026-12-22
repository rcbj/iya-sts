---
title: "A new country, a Tor exit and a refused second factor are mailed"
kind: changed
issue: 2162
pr: 2328
---

A sign-in from a country the person has not signed in from before, or from a
Tor exit, is now mailed whatever its risk level, LOW and unscored included
(ASVS 5.0.0 6.3.5). Until now those were mailed only at or above
`mail.signInAlertLevel` (MEDIUM), although the setting and the #2162 note said
otherwise. The other kinds still wait for that level.

A sign-in that gets past its first factor and is then refused at its second (a
one-time code, a recovery code, a passkey, a password after a wallet, an
emailed code or link, a wallet holding somebody else's credential) is now
mailed to the person too, with when and which factor. At most one such message
goes in `mail.secondFactorAlertWindowS` (new, an hour by default, per realm),
so somebody who knows the password cannot fill the mailbox. The sign-in's
answer does not change. Development mode, which checks no first factor, sends
none.

**Upgrading.** Nothing to run. Both are sent only where mail is configured and
`mail.signInAlerts` is on. In product mode mail is on wherever a transport is
configured. See [Mail](mail.md#default-in-product-mode) and
[Risk scoring](risk-scoring.md#the-person-is-told-of-an-unusual-sign-in).
