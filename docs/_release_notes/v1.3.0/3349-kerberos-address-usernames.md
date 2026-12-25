---
title: "A person whose username is an address gets Kerberos tickets"
kind: fixed
issue: 3349
pr: 3414
---
A person whose username holds an `@`, such as `alice@people.example.com`, now
has Kerberos keys and tickets in product mode, at the KDC, over SPNEGO and in
a token exchange. Somebody who already has a password gets the keys at their
next sign-in. A username that is also another person's principal, or that ends
in the name of a trusted Kerberos realm, gets no ticket.
