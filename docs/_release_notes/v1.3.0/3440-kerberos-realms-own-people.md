---
title: "Kerberos between realms of this service: each realm answers for its own people"
kind: security
issue: 3440
backport: "1.2.x, 1.1.x"
---
Where two trust realms of this service trust each other's Kerberos, a person's
sign-out, username and account are asked of the person's own realm, whichever
of the two a ticket is shown to. Nothing needs to be configured.

In a service of several cells the person's home cell is asked. A cell of an
earlier version cannot answer that: until a person's home cell is upgraded,
their Kerberos tickets are answered with "try again" where a service accepts
them, or acts for the person with them, in the cells that are. Upgrade the
cells close together; signing in with a password goes on meanwhile.

A Kerberos trust of type external names a realm of another service. A record
of that type with the name of a trust realm of this service is not used; pair
the two realms instead. A trust between two realms of this service needs both
halves with the same keys, as Pair writes them; the trusts page says where
they differ. Pair now gives both realms new keys.

Cross-realm tickets issued under a trust key rotated before the upgrade are
refused (KRB error 28) until they expire, at most one ticket lifetime; to
avoid it, upgrade more than one ticket lifetime after the last trust
rotation, or have affected users renew their tickets (kdestroy and kinit, or
klist purge on Windows).
