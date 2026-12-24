---
title: "Password guesses sent together"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
The Kerberos KDC checked every guess at a principal that arrived before the first
had failed. It now checks one at a time, so the limit holds. Guesses at an
application's client secret over WS-Trust are now limited, as a person's are.
