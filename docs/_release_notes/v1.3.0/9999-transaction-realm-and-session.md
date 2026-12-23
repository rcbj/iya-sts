---
title: "A transaction identifier is good in the realm it was made for"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
An identifier a service administrator made in one realm redeemed the same
operation in another. It is now good only where it was made. On the sign-in
pages, a status handle can be read or revoked only from the browser it was given
to. Without a database, used and expired identifiers are now cleared from
memory.
