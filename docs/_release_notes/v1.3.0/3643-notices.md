---
title: "Refused Kerberos sign-ins and new ways to sign in are told to the person"
kind: security
issue: 3643
pr: 3644
backport: "1.2.x, 1.1.x"
---
A password refused at Kerberos pre-authentication is recorded as at the other
sign-in doors, so risk scoring counts it and a run of refusals is mailed to the
person. A wrong one-time code given there after the right password is mailed
too.
The credential-change notice also covers a link to a sign-in partner, a
self-issued ID key, a HOBA key and, where people sign in with a wallet, a wallet
credential. The mails need a mail transport, as before. On 1.1.x the refused
password is recorded for risk scoring only.
