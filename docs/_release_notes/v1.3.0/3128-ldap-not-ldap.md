---
title: "An LDAP connection that does not speak LDAP is closed"
kind: security
issue: 3128
pr: 3129
backport: "1.2.x, 1.1.x"
---

The limits on the size of an LDAP message (`ldap.maxMessageBytes` and
`ldap.maxMessageBytesBeforeBind`) hold for every connection. One whose bytes
are not an LDAP message is closed at the first of them (`STS-LDAP-0227`).
