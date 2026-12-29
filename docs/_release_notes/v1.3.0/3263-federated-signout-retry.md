---
title: "A partner's sign-out can be sent again after a failure"
kind: fixed
issue: 3263
backport: "1.2.x, 1.1.x"
---
A back-channel logout this service could not carry out was refused as a replay
when the partner retried it. An encrypted ID Token that came with a token
refresh ended the session; it is now decrypted. The console no longer shows an
encryption key as set on a relationship that has none.
