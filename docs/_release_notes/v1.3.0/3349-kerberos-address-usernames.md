---
title: "A person whose username is an address gets Kerberos tickets"
kind: added
issue: 3349
pr: 3414
---
A person whose username holds an `@`, such as `alice@people.example.com`, now
has Kerberos keys and tickets in product mode, at the KDC, over SPNEGO and in
a token exchange. Somebody who already has a password gets the keys at their
next sign-in. A name sent as an enterprise name (NT-ENTERPRISE, `kinit -E`) is
the username first, then a `userPrincipalName` or a `mail`. It is refused
(`STS-KRB-0282`) where it could mean two people. A username that is also
another person's principal, or that ends in the name of a trusted Kerberos
realm, gets no ticket.

Where a realm has a KDC, a new username that would be written like another
person's as a principal, `alice@example.com` beside `alice` in `EXAMPLE.COM` or
the reverse, is refused at every place that creates a person (`STS-LDAP-0310`).
People who are already there keep their usernames.

A person's principal is their username as the directory spells it, whatever
they typed at the sign-in. A pseudonym is not a principal, and nor is the
username in another letter case.
